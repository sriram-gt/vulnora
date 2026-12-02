"""Scan-job registry (Phase 8, Milestone 3).

POST /api/scans no longer blocks until the CLI finishes: it creates a
scan job, starts the scan in a background thread, and returns the job
id immediately (202). GET /api/scan-jobs/{job_id} polls the job; the
job carries the stage the scan is in plus one entry per scanner, which
moves from ``pending`` to its real Phase 2 status (ok / unavailable /
timeout / failed / invalid_output / not_applicable) as the CLI reports
it — never a fabricated percentage, and a failed scanner is never
shown as successful.

Concurrency: exactly one scan runs at a time, enforced by the same
single-scan semaphore the synchronous endpoint used
(``SCAN_LOCK``). A second POST while a scan is running gets 409
``scan_already_running`` naming the running job, so the caller can
poll that job instead of starting a duplicate scan.

Persistence — deliberately none. Jobs live in memory only, in this
process:

- A server restart loses every job record. GET on a job id from
  before the restart is 404 (``scan job not found``). The job record
  is the only thing lost: a scan that was running when the server
  died is an orphaned CLI child process. It may finish writing its
  assessment file under ``<project>/.vulnora/assessments/``, but the
  dead server never imports it, so the assessment does not appear in
  the dashboard until it is imported explicitly
  (``POST /api/assessments/{aid}/import``) or the project is scanned
  again (idempotent; the cache makes the re-scan fast). The semaphore
  is in-memory too, so a restart can never leave it wedged.
- Completed/failed jobs are kept (newest first, capped at 50) so a
  finished scan stays inspectable after the fact; there is no
  separate cleanup thread — the cap is enforced on insert.

The registry is deliberately dumb: it stores dicts and guards them
with one lock. All scan behaviour (running the CLI, importing the
assessment) lives in ``app.py``; the registry only tracks state.
Reads return deep copies so a concurrent worker mutation can never
corrupt a response being serialised.
"""
from __future__ import annotations

import copy
import logging
import os
import secrets
import signal
import threading
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# Single-scan semaphore (was SCAN_LOCK in app.py before Milestone 3).
SCAN_LOCK = threading.Semaphore(1)

_MAX_JOBS = 50

# Job statuses. ``queued`` is transient (the worker thread starts
# immediately, so a job is usually ``running`` by the time the caller
# polls); ``completed`` means the CLI exited 0, ``partial`` means it
# exited 3 (assessment stored, one or more scanners incomplete),
# ``failed`` means no assessment was produced or imported, and
# ``cancelled`` means the operator cancelled the scan (Phase 9 §9) —
# a cancelled scan never imports an assessment and never reports
# success, even if the CLI had already written a file.
JOB_STATUSES = ("queued", "running", "completed", "partial", "failed", "cancelled")
# Honest stage labels only — there is no percentage anywhere in this
# model. ``scanning`` covers the whole CLI run (discovery + scanners);
# ``importing`` covers the assessment-file import after the CLI exits.
JOB_STAGES = ("queued", "starting", "scanning", "importing", "done", "failed", "cancelled")
# Per-scanner states. ``pending`` means "planned, no result reported
# yet" — it is not a claim the scanner is running. The remaining
# values are the Phase 2 ScannerResult statuses, verbatim.
SCANNER_STATES = ("pending", "ok", "unavailable", "timeout", "failed",
                  "invalid_output", "not_applicable")


class ScanBusy(Exception):
    """A scan is already running; carries the running job's id."""

    def __init__(self, running_job_id: str | None):
        super().__init__("a scan is already running")
        self.running_job_id = running_job_id


def new_job_id() -> str:
    """12-hex job id, same shape as an assessment id."""
    return secrets.token_hex(6)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class ScanJobRegistry:
    """Thread-safe in-memory store of scan-job dicts."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict] = {}
        # Cancellation state (Phase 9 §9). The worker thread polls
        # ``is_cancel_requested`` while the CLI runs; ``cancel`` also
        # SIGTERMs the registered CLI process group so a scan blocked
        # in a scanner does not have to finish before it can stop.
        # The worker escalates to SIGKILL after its grace period.
        self._cancel_requested: set[str] = set()
        self._procs: dict[str, int] = {}  # job_id -> CLI process-group pid

    def create(self, path: str) -> dict:
        job = {
            "id": new_job_id(),
            "status": "queued",
            "stage": "queued",
            # The directory name is a provisional display name only;
            # the real project_name comes from the assessment once the
            # scan imports (same source as GET /api/assessments).
            "project_name": path.rsplit("/", 1)[-1] or path,
            "path": path,
            "assessment_id": None,
            "summary": None,
            "scanner_status": {},
            "partial": False,
            "incomplete_scanners": [],
            "scanners": [],
            "error": None,
            "created_at": _now(),
            "started_at": None,
            "finished_at": None,
            "duration_s": None,
            "log": "",
            "projection_sync": None,
        }
        with self._lock:
            self._jobs[job["id"]] = job
            self._prune_locked()
        return copy.deepcopy(job)

    def get(self, job_id: str) -> dict | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return copy.deepcopy(job) if job is not None else None

    def list(self) -> list[dict]:
        with self._lock:
            return [copy.deepcopy(j) for j in reversed(list(self._jobs.values()))]

    def update(self, job_id: str, **fields) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is not None:
                job.update(fields)

    def set_scanners_planned(self, job_id: str, names: list[str]) -> None:
        """Initialise the per-scanner list from the CLI's plan event.

        Every planned scanner starts ``pending``: no result has been
        reported for it yet. A scanner the CLI never plans (e.g.
        ``vulnora-check`` on a non-Next.js project) never appears,
        instead of sitting ``pending`` forever."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job["scanners"] = [
                {"name": n, "status": "pending", "detail": None,
                 "duration_s": None, "findings": None, "cached": False,
                 "cache_status": None, "scoped": False} for n in names
            ]

    def set_scanner(self, job_id: str, event: dict) -> None:
        """Apply one CLI scanner event (kind == "scanner").

        Unknown names (should not happen — the plan names them all)
        are appended rather than dropped, so a result is never lost.
        The detail is stored as the CLI reported it; the CLI already
        redacts it before printing the progress line."""
        name = str(event.get("name", ""))
        status = str(event.get("status", "failed"))
        if status not in SCANNER_STATES:
            status = "failed"
        entry = {
            "name": name,
            "status": status,
            "detail": event.get("detail") or None,
            "duration_s": event.get("duration_s"),
            "findings": event.get("findings"),
            "cached": bool(event.get("cached", False)),
            "cache_status": event.get("cache_status"),
            "scoped": bool(event.get("scoped", False)),
        }
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            for i, existing in enumerate(job["scanners"]):
                if existing["name"] == name:
                    job["scanners"][i] = entry
                    return
            job["scanners"].append(entry)

    def apply_scanner_details(self, job_id: str, details: dict) -> None:
        """Enrich per-scanner entries from the imported assessment's
        ``scanner_details`` (the authoritative record: it adds the
        cache status, retry count and report size the progress line
        does not carry). Progress-line values are kept when the
        assessment has no entry for a scanner."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            by_name = {s["name"]: s for s in job["scanners"]}
            for name, d in (details or {}).items():
                if not isinstance(d, dict):
                    continue
                entry = by_name.get(name)
                if entry is None:
                    entry = {"name": name, "status": "pending", "detail": None,
                             "duration_s": None, "findings": None,
                             "cached": False, "cache_status": None,
                             "scoped": False}
                    job["scanners"].append(entry)
                    by_name[name] = entry
                entry["status"] = d.get("status", entry["status"])
                entry["detail"] = d.get("detail") or entry["detail"]
                entry["duration_s"] = d.get("duration_s", entry["duration_s"])
                entry["findings"] = d.get("findings", entry["findings"])
                entry["cached"] = bool(d.get("cached", entry["cached"]))
                entry["cache_status"] = d.get("cache_status", entry["cache_status"])
                entry["scoped"] = bool(d.get("scoped", entry["scoped"]))
                entry["retries"] = d.get("retries")
                entry["report_bytes"] = d.get("report_bytes")

    def running_job_id(self) -> str | None:
        with self._lock:
            for job in reversed(list(self._jobs.values())):
                if job["status"] in ("queued", "running"):
                    return job["id"]
        return None

    def finish(self, job_id: str, status: str, **fields) -> None:
        """Mark a job terminal, stamping finished_at / duration_s."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            finished_at = _now()
            job.update(fields)
            job["status"] = status
            if status in ("completed", "partial"):
                job["stage"] = "done"
            elif status == "cancelled":
                job["stage"] = "cancelled"
            else:
                job["stage"] = "failed"
            job["finished_at"] = finished_at
            if job.get("started_at"):
                try:
                    start = datetime.fromisoformat(job["started_at"])
                    end = datetime.fromisoformat(finished_at)
                    job["duration_s"] = round((end - start).total_seconds(), 3)
                except ValueError:
                    job["duration_s"] = None
            self._cancel_requested.discard(job_id)
            self._procs.pop(job_id, None)

    # --- Cancellation (Phase 9 §9) -----------------------------------------

    def register_process(self, job_id: str, pid: int) -> None:
        """Record the CLI subprocess pid so ``cancel`` can signal its
        process group. Called by the worker once Popen returns."""
        with self._lock:
            self._procs[job_id] = pid

    def unregister_process(self, job_id: str) -> None:
        with self._lock:
            self._procs.pop(job_id, None)

    def request_cancel(self, job_id: str) -> bool:
        """Flag a job for cancellation. True when the job exists and is
        still running; False for unknown or already-terminal jobs.
        The flag alone is enough for the worker's poll loop; ``cancel``
        additionally signals the process group immediately."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["status"] not in ("queued", "running"):
                return False
            self._cancel_requested.add(job_id)
            return True

    def is_cancel_requested(self, job_id: str) -> bool:
        with self._lock:
            return job_id in self._cancel_requested

    def cancel(self, job_id: str) -> bool:
        """Cancel a running job: set the flag and SIGTERM its CLI
        process group (the worker escalates to SIGKILL after its grace
        period and reaps the child). Returns False when the job is
        unknown or already terminal. A missing process group is not an
        error — the flag still stops the worker at its next check."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job["status"] not in ("queued", "running"):
                return False
            self._cancel_requested.add(job_id)
            pid = self._procs.get(job_id)
        if pid is not None:
            try:
                os.killpg(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            except OSError as exc:
                logger.warning("cancel job %s: killpg(%s) failed: %s", job_id, pid, exc)
        return True

    def clear(self) -> None:
        """Drop all jobs. Tests only — never called by the server."""
        with self._lock:
            self._jobs.clear()
            self._cancel_requested.clear()
            self._procs.clear()

    def _prune_locked(self) -> None:
        """Keep at most _MAX_JOBS jobs: drop the oldest terminal ones
        first; a running job is never pruned."""
        while len(self._jobs) > _MAX_JOBS:
            for jid, job in self._jobs.items():
                if job["status"] not in ("queued", "running"):
                    del self._jobs[jid]
                    break
            else:
                break


# Process-wide registry. One server process == one registry; a restart
# starts empty (see the module docstring for what that means).
JOBS = ScanJobRegistry()


def start_scan(path: str, worker) -> dict:
    """Create a job and run ``worker(job_id, path)`` in a background
    thread. Raises ScanBusy (409 at the API layer) when another scan
    is already running. The semaphore is released by the worker
    thread when it finishes, whatever happens inside the worker."""
    if not SCAN_LOCK.acquire(blocking=False):
        raise ScanBusy(JOBS.running_job_id())
    job = JOBS.create(path)

    def _run() -> None:
        try:
            worker(job["id"], path)
        finally:
            SCAN_LOCK.release()

    thread = threading.Thread(target=_run, daemon=True,
                              name=f"vulnora-scan-{job['id']}")
    thread.start()
    return copy.deepcopy(job)
