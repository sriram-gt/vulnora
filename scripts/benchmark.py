#!/usr/bin/env python3
"""Vulnora benchmark harness (Phase 10, §7).

Measures real CLI scans end-to-end — never synthetic or invented numbers.
Every run drives the actual hardened configuration: the bubblewrap
sandbox stays on, scan-root/auth rules stay as configured, and no
security restriction is relaxed for speed. If a scanner fails, the
failure is recorded in the results, never omitted.

What is measured per run
-------------------------
* Full-scan wall-clock time (the CLI subprocess, timed from the outside).
* Per-scanner wall time, status, finding count and cache state, parsed
  from the CLI's machine-readable ``VULNORA-PROGRESS`` lines.
* Scan-tree CPU seconds and peak tree RSS, sampled from /proc while the
  CLI runs (CLI process + all scanner subprocesses). CPU is a sampled
  estimate (0.25 s poll); peak RSS is the highest sampled tree total.
* Target size before/after the scan and the size of the generated
  ``.vulnora`` directory (scanner reports are transient temp files and
  are not retained; /tmp free space is recorded before/after instead).
* CLI exit code, sandbox status, scanner versions, Trivy DB state,
  OSV offline-DB state, cache state (cold ``--no-cache`` vs warm),
  git HEAD, and host/OS/CPU/memory details.

Run modes
---------
* ``full``   — all scanners in parallel, exactly as a user scan runs.
* ``single`` — one scanner at a time (``--scanners <name>``), so each
  scanner's isolated wall time is visible without parallel contention.
  (``vulnora-check`` still runs as an extra task on Next.js/Supabase
  projects; its time is reported separately.)
* ``trivy-cold-db`` — the Trivy vulnerability DB is temporarily moved
  aside (and always restored) before a Trivy-only scan. In the
  hardened configuration a sandboxed Trivy with no cached DB fails
  closed to ``unavailable`` — that fail-closed cost is the honest
  cold-DB number. The host-side provisioning cost (``trivy fs
  --download-db-only``) is measured separately with
  ``--include-db-download``.
* ``trivy-db-download`` — time + size of provisioning a fresh Trivy DB
  into a scratch cache directory (network download, host-side only).

Usage
-----
    # Fixture baselines: 3 cold full scans + 2 warm full scans each,
    # plus 2 isolated runs per scanner, per fixture:
    python3 scripts/benchmark.py

    # Only the large-repo target, 2 cold full scans:
    python3 scripts/benchmark.py --targets large --runs 2 --no-singles

    # Include the (slow, network) Trivy DB provisioning measurement:
    python3 scripts/benchmark.py --include-db-download

    # Keep the scratch workdir (cloned repo, fixture copies) for inspection:
    python3 scripts/benchmark.py --keep-workdir

Results are written as JSON to ``scripts/benchmark-results/`` and a
human-readable summary is printed. Nothing in this harness writes to
the repository under test except the scratch copies it creates under
the workdir (default ``/tmp/vulnora-bench``); the fixtures themselves
are only ever read, and ``.vulnora`` state is stripped from each copy
so every cold run starts from a fresh project identity.

Environment notes (this VM): /tmp is a 512 MB tmpfs, so the harness
sets ``VULNORA_MIN_TMP_MB=10`` for the CLI subprocesses. Fixture
copies are small once ``.vulnora`` is stripped (the vulnerable
fixture is 34 MB on disk, ~all of it stored ``.vulnora`` history).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CLI_DIR = REPO / "cli"
VENV_PYTHON = REPO / ".venv" / "bin" / "python"
RESULTS_DIR = REPO / "scripts" / "benchmark-results"

FIXTURES = {
    "vulnerable": REPO / "fixtures" / "vulnerable-nextjs-supabase",
    "clean": REPO / "fixtures" / "clean-nextjs-supabase",
}

# A moderately-sized, real-world, MIT-licensed Next.js application.
# Cloned with --depth 1; the exact commit is recorded in the results.
LARGE_REPO = {
    "name": "shadcn-ui/taxonomy",
    "url": "https://github.com/shadcn-ui/taxonomy.git",
    "license": "MIT",
    "description": "Open-source Next.js 13 application (App Router, "
                   "server components, Prisma, auth) by shadcn.",
}

PROGRESS_PREFIX = "VULNORA-PROGRESS "
ASSESSMENT_RE = re.compile(r"Assessment ([0-9a-f]+): (\d+) findings")
SAMPLE_INTERVAL_S = 0.25


# --------------------------------------------------------------------------
# Environment
# --------------------------------------------------------------------------

def _run_capture(argv, timeout=60):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (p.returncode, p.stdout.strip(), p.stderr.strip())
    except Exception as e:  # noqa: BLE001 - record, don't crash the harness
        return (-1, "", f"{type(e).__name__}: {e}")


def _cpu_model():
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _cgroup_cpu():
    """Shared-CPU quota, e.g. '1.5 cpus' — the VM's real budget."""
    try:
        quota = Path("/sys/fs/cgroup/cpu.max").read_text().strip().split()
        if len(quota) == 2 and quota[0] != "max":
            return round(int(quota[0]) / int(quota[1]), 2)
    except (OSError, ValueError):
        pass
    return None


def _mem_total_mb():
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return round(int(line.split()[1]) / 1024)
    except OSError:
        pass
    return None


def _trivy_db_info():
    cache = Path(os.environ.get("TRIVY_CACHE_DIR") or Path.home() / ".cache" / "trivy")
    db = cache / "db" / "trivy.db"
    meta = cache / "db" / "metadata.json"
    info = {"cache_dir": str(cache), "present": db.is_file() and db.stat().st_size > 0,
            "size_bytes": db.stat().st_size if db.is_file() else 0}
    if meta.is_file():
        try:
            m = json.loads(meta.read_text())
            info["downloaded_at"] = m.get("DownloadedAt")
            info["updated_at"] = m.get("UpdatedAt")
            info["next_update"] = m.get("NextUpdate")
        except (OSError, ValueError):
            pass
    return info


def _osv_db_info():
    root = Path(os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY") or
                os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    zips = []
    for sub in ("osv-scalibr", "osv-scanner"):
        d = root / sub
        if d.is_dir():
            zips += [str(p) for p in d.rglob("all.zip")]
    return {"cache_root": str(root), "present": bool(zips), "zips": zips}


def collect_environment():
    python = str(VENV_PYTHON) if VENV_PYTHON.is_file() else sys.executable
    rc, out, _ = _run_capture([python, "-c",
                               "import sys; sys.path.insert(0, 'cli'); "
                               "from vulnora_cli.sandbox import sandbox_summary; "
                               "print(sandbox_summary())"], timeout=60)
    sandbox = out.splitlines()[-1] if out else f"sandbox probe failed (rc={rc})"
    versions = {}
    for name, argv in (
        ("gitleaks", [str(REPO / "tools" / "gitleaks"), "version"]),
        ("trivy", [str(REPO / "tools" / "trivy"), "--version"]),
        ("osv-scanner", [str(REPO / "tools" / "osv-scanner"), "--version"]),
        ("semgrep", [str(REPO / ".venv" / "bin" / "semgrep"), "--version"]),
        ("bwrap", ["bwrap", "--version"]),
    ):
        rc, out, err = _run_capture(argv, timeout=120)
        versions[name] = (out or err).splitlines()[0] if (out or err) else f"unavailable (rc={rc})"
    rc, head, _ = _run_capture(["git", "-C", str(REPO), "rev-parse", "HEAD"])
    rc2, branch, _ = _run_capture(["git", "-C", str(REPO), "branch", "--show-current"])
    rc3, status, _ = _run_capture(["git", "-C", str(REPO), "status", "--porcelain"])
    return {
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "kernel": platform.version(),
            "cpu_model": _cpu_model(),
            "cpu_logical": os.cpu_count(),
            "cpu_cgroup_quota": _cgroup_cpu(),
            "mem_total_mb": _mem_total_mb(),
            "python": platform.python_version(),
            "tmpfs_tmp_mb": shutil.disk_usage("/tmp").total // (1024 * 1024),
        },
        "repo": {"path": str(REPO), "branch": branch or "?",
                 "head": head or "?", "dirty": bool(status),
                 "dirty_files": status.splitlines() if status else []},
        "sandbox": sandbox,
        "scanner_versions": versions,
        "trivy_db": _trivy_db_info(),
        "osv_offline_db": _osv_db_info(),
        "notes": [
            "Sandbox stays ON for every benchmark run (hardened config).",
            "VULNORA_MIN_TMP_MB=10 set for CLI subprocesses (/tmp is a 512 MB tmpfs).",
            "OSV offline DBs are not provisioned on this host; every scan is partial (exit 3, OSV only).",
        ],
    }


# --------------------------------------------------------------------------
# /proc tree sampler: CPU seconds + peak RSS of the CLI + its children
# --------------------------------------------------------------------------

def _proc_stat(pid):
    """(utime+stime ticks, rss bytes) for one pid, or None if gone."""
    try:
        parts = Path(f"/proc/{pid}/stat").read_text().split()
        ticks = int(parts[13]) + int(parts[14])
        rss = int(parts[23]) * resource.getpagesize()
        return ticks, rss
    except (OSError, ValueError, IndexError):
        return None


def _children_map():
    """{ppid: [child pids]} from /proc."""
    children = {}
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                parts = (entry / "stat").read_text().split()
                ppid = int(parts[3])
                children.setdefault(ppid, []).append(int(entry.name))
            except (OSError, ValueError, IndexError):
                continue
    except OSError:
        pass
    return children


class TreeSampler(threading.Thread):
    """Polls the CLI process tree; accumulates CPU ticks and peak RSS."""

    def __init__(self, root_pid):
        super().__init__(daemon=True)
        self.root_pid = root_pid
        self.ticks_per_sec = os.sysconf("SC_CLK_TCK")
        self.cpu_seconds = 0.0
        self.peak_rss_bytes = 0
        self._stop_event = threading.Event()
        self._last_ticks = {}

    def _tree_pids(self):
        children = _children_map()
        seen = {self.root_pid}
        stack = [self.root_pid]
        while stack:
            pid = stack.pop()
            for child in children.get(pid, []):
                if child not in seen:
                    seen.add(child)
                    stack.append(child)
        return seen

    def run(self):
        while not self._stop_event.is_set():
            total_rss = 0
            for pid in self._tree_pids():
                sample = _proc_stat(pid)
                if sample is None:
                    self._last_ticks.pop(pid, None)
                    continue
                ticks, rss = sample
                total_rss += rss
                prev = self._last_ticks.get(pid)
                if prev is not None and ticks > prev:
                    self.cpu_seconds += (ticks - prev) / self.ticks_per_sec
                self._last_ticks[pid] = ticks
            self.peak_rss_bytes = max(self.peak_rss_bytes, total_rss)
            self._stop_event.wait(SAMPLE_INTERVAL_S)

    def stop(self):
        self._stop_event.set()
        self.join(timeout=5)


# --------------------------------------------------------------------------
# One CLI scan
# --------------------------------------------------------------------------

def _du_bytes(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += Path(root, f).stat().st_size
            except OSError:
                pass
    return total


def _tmp_free_mb():
    u = shutil.disk_usage("/tmp")
    return round(u.free / (1024 * 1024), 1)


def run_cli_scan(target, extra_args, label, env_extra=None):
    """Run one real CLI scan; return the measured record."""
    python = str(VENV_PYTHON) if VENV_PYTHON.is_file() else sys.executable
    env = dict(os.environ)
    env["PYTHONPATH"] = str(CLI_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    env["VULNORA_MIN_TMP_MB"] = "10"
    if env_extra:
        env.update(env_extra)
    target = Path(target)
    size_before = _du_bytes(target)
    tmp_free_before = _tmp_free_mb()
    rusage_before = resource.getrusage(resource.RUSAGE_CHILDREN)

    # No --no-fail-on-error: the exit code is part of the measurement
    # (0 = all scanners ok, 3 = partial, e.g. OSV unavailable).
    argv = [python, "-m", "vulnora_cli", "scan", str(target), *extra_args]
    t0 = time.monotonic()
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, env=env)
    sampler = TreeSampler(proc.pid)
    sampler.start()
    stdout, _ = proc.communicate()
    wall = time.monotonic() - t0
    sampler.stop()
    rusage_after = resource.getrusage(resource.RUSAGE_CHILDREN)

    events, plan = [], None
    for line in stdout.splitlines():
        if line.startswith(PROGRESS_PREFIX):
            try:
                ev = json.loads(line[len(PROGRESS_PREFIX):])
            except ValueError:
                continue
            if ev.get("kind") == "plan":
                plan = ev
            elif ev.get("kind") == "scanner":
                events.append(ev)
    scanners = {e["name"]: {"status": e["status"], "detail": e.get("detail", ""),
                            "duration_s": e["duration_s"], "findings": e["findings"],
                            "cached": e["cached"], "cache_status": e["cache_status"],
                            "scoped": e.get("scoped", False)}
                for e in events}
    m = ASSESSMENT_RE.search(stdout)
    vulnora_dir = target / ".vulnora"
    record = {
        "label": label,
        "argv": argv,
        "exit_code": proc.returncode,
        "wall_s": round(wall, 3),
        "cpu_seconds_sampled": round(sampler.cpu_seconds, 2),
        "peak_tree_rss_mb": round(sampler.peak_rss_bytes / (1024 * 1024), 1),
        "cli_process_cpu_s": round(
            (rusage_after.ru_utime + rusage_after.ru_stime)
            - (rusage_before.ru_utime + rusage_before.ru_stime), 3),
        "scanners": scanners,
        "planned_scanners": (plan or {}).get("scanners"),
        "assessment_id": m.group(1) if m else None,
        "findings_total": int(m.group(2)) if m else None,
        "partial": "PARTIAL" in stdout,
        "target_bytes_before": size_before,
        "target_bytes_after": _du_bytes(target),
        "vulnora_dir_bytes": _du_bytes(vulnora_dir) if vulnora_dir.is_dir() else 0,
        "tmp_free_mb_before": tmp_free_before,
        "tmp_free_mb_after": _tmp_free_mb(),
        "stdout_tail": stdout.splitlines()[-8:],
    }
    return record


# --------------------------------------------------------------------------
# Target preparation
# --------------------------------------------------------------------------

def fresh_copy(src, dest):
    """Copy a fixture/repo target, stripping generated state (.vulnora, .git)."""
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns(".vulnora", ".git"))
    return dest


def clone_large_repo(workdir):
    dest = workdir / "taxonomy"
    if dest.exists():
        return dest
    rc, out, err = _run_capture(
        ["git", "clone", "--depth", "1", LARGE_REPO["url"], str(dest)], timeout=600)
    if rc != 0:
        raise RuntimeError(f"git clone failed (rc={rc}): {err or out}")
    return dest


def repo_commit(dest):
    rc, out, _ = _run_capture(["git", "-C", str(dest), "rev-parse", "HEAD"])
    rc2, branch, _ = _run_capture(["git", "-C", str(dest), "branch", "--show-current"])
    return {"commit": out if rc == 0 else "?", "branch": branch if rc2 == 0 else "?"}


# --------------------------------------------------------------------------
# Aggregation
# --------------------------------------------------------------------------

def _stats(values):
    vals = sorted(values)
    n = len(vals)
    if n == 0:
        return {"n": 0}
    mid = vals[n // 2] if n % 2 else (vals[n // 2 - 1] + vals[n // 2]) / 2
    return {"n": n, "median": round(mid, 3), "min": round(vals[0], 3),
            "max": round(vals[-1], 3), "values": [round(v, 3) for v in vals]}


def summarize_runs(name, runs):
    """Median/min/max over repeated runs of the same configuration."""
    summary = {"target": name, "runs": len(runs),
               "wall_s": _stats([r["wall_s"] for r in runs]),
               "cpu_seconds_sampled": _stats([r["cpu_seconds_sampled"] for r in runs]),
               "peak_tree_rss_mb": _stats([r["peak_tree_rss_mb"] for r in runs]),
               "exit_codes": sorted({r["exit_code"] for r in runs}),
               "findings_total": sorted({r["findings_total"] for r in runs}),
               "partial": sorted({r["partial"] for r in runs})}
    scanner_names = sorted({s for r in runs for s in r["scanners"]})
    summary["scanners"] = {}
    for s in scanner_names:
        durs = [r["scanners"][s]["duration_s"] for r in runs if s in r["scanners"]]
        summary["scanners"][s] = {
            "duration_s": _stats(durs),
            "status": sorted({r["scanners"][s]["status"] for r in runs if s in r["scanners"]}),
            "findings": sorted({r["scanners"][s]["findings"] for r in runs if s in r["scanners"]}),
            "cache_status": sorted({r["scanners"][s]["cache_status"] for r in runs if s in r["scanners"]}),
        }
    return summary


# --------------------------------------------------------------------------
# Trivy DB: cold (fail-closed) + provisioning download
# --------------------------------------------------------------------------

class HiddenTrivyDb:
    """Temporarily move the Trivy DB aside; always restore it."""

    def __init__(self):
        self.cache = Path(os.environ.get("TRIVY_CACHE_DIR") or Path.home() / ".cache" / "trivy")
        self.db = self.cache / "db"
        self.hidden = self.cache / "db.hidden-bench"
        self.moved = False

    def __enter__(self):
        if self.hidden.exists():
            shutil.rmtree(self.hidden)
        if self.db.is_dir():
            self.db.rename(self.hidden)
            self.moved = True
        return self

    def __exit__(self, *exc):
        if self.moved and self.hidden.is_dir():
            if self.db.is_dir():
                shutil.rmtree(self.db)
            self.hidden.rename(self.db)
        return False


def measure_trivy_db_download(workdir, timeout_s=900):
    """Time a fresh Trivy DB download into a scratch cache dir (host-side)."""
    scratch = workdir / "trivy-db-download"
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True)
    env = dict(os.environ)
    env["TRIVY_CACHE_DIR"] = str(scratch)
    t0 = time.monotonic()
    try:
        p = subprocess.run([str(REPO / "tools" / "trivy"), "fs", "--download-db-only",
                            "--cache-dir", str(scratch), str(REPO / "fixtures" / "clean-nextjs-supabase")],
                           capture_output=True, text=True, timeout=timeout_s, env=env)
        wall = time.monotonic() - t0
        return {"wall_s": round(wall, 3), "exit_code": p.returncode,
                "db_bytes": _du_bytes(scratch),
                "stderr_tail": p.stderr.splitlines()[-5:] if p.stderr else []}
    except subprocess.TimeoutExpired:
        return {"wall_s": round(time.monotonic() - t0, 3), "exit_code": "timeout",
                "db_bytes": _du_bytes(scratch),
                "stderr_tail": [f"download did not finish within {timeout_s}s; "
                                "scratch cache left in place, DB incomplete"]}


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Vulnora benchmark harness (Phase 10 §7)")
    ap.add_argument("--targets", default="fixtures,large",
                    help="comma list: fixtures, large (default: fixtures,large)")
    ap.add_argument("--runs", type=int, default=3, help="cold full-scan runs per fixture (default 3)")
    ap.add_argument("--warm-runs", type=int, default=2, help="warm full-scan runs per fixture (default 2)")
    ap.add_argument("--single-runs", type=int, default=2, help="isolated runs per scanner (default 2)")
    ap.add_argument("--large-runs", type=int, default=2, help="cold full-scan runs on the large repo (default 2)")
    ap.add_argument("--no-singles", action="store_true", help="skip isolated per-scanner runs")
    ap.add_argument("--include-db-download", action="store_true",
                    help="also measure a fresh Trivy DB download (network, slow)")
    ap.add_argument("--workdir", default="/tmp/vulnora-bench", help="scratch dir (default /tmp/vulnora-bench)")
    ap.add_argument("--keep-workdir", action="store_true", help="do not delete the scratch workdir")
    ap.add_argument("--out", default=None, help="results JSON path (default scripts/benchmark-results/<timestamp>.json)")
    args = ap.parse_args()

    workdir = Path(args.workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_path = Path(args.out) if args.out else RESULTS_DIR / f"benchmark-{stamp}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    results = {"harness": "scripts/benchmark.py", "generated_at_utc": stamp,
               "environment": collect_environment(), "sections": {}}
    targets = {t.strip() for t in args.targets.split(",") if t.strip()}

    def log(msg):
        print(f"[bench] {msg}", flush=True)

    try:
        if "fixtures" in targets:
            for name, src in FIXTURES.items():
                log(f"fixture {name}: {args.runs}x cold full scans")
                cold = []
                for i in range(args.runs):
                    copy = fresh_copy(src, workdir / f"{name}-cold-{i}")
                    cold.append(run_cli_scan(copy, ["--no-cache"], f"{name} cold full #{i + 1}"))
                    shutil.rmtree(copy, ignore_errors=True)
                results["sections"][f"{name}_cold_full"] = {
                    "target": str(src), "cache": "cold (--no-cache)",
                    "summary": summarize_runs(name, cold), "runs": cold}
                if args.warm_runs:
                    log(f"fixture {name}: warm-up + {args.warm_runs}x warm full scans")
                    copy = fresh_copy(src, workdir / f"{name}-warm")
                    run_cli_scan(copy, [], f"{name} warm-up (unmeasured)")
                    warm = [run_cli_scan(copy, [], f"{name} warm full #{i + 1}")
                            for i in range(args.warm_runs)]
                    shutil.rmtree(copy, ignore_errors=True)
                    results["sections"][f"{name}_warm_full"] = {
                        "target": str(src), "cache": "warm (cache enabled, after 1 warm-up scan)",
                        "summary": summarize_runs(name, warm), "runs": warm}
                if not args.no_singles:
                    for scanner in ("gitleaks", "semgrep", "trivy", "osv-scanner"):
                        log(f"fixture {name}: {args.single_runs}x isolated {scanner}")
                        singles = []
                        for i in range(args.single_runs):
                            copy = fresh_copy(src, workdir / f"{name}-single-{scanner}-{i}")
                            singles.append(run_cli_scan(
                                copy, ["--no-cache", "--scanners", scanner],
                                f"{name} isolated {scanner} #{i + 1}"))
                            shutil.rmtree(copy, ignore_errors=True)
                        results["sections"][f"{name}_single_{scanner}"] = {
                            "target": str(src), "cache": "cold (--no-cache)",
                            "summary": summarize_runs(name, singles), "runs": singles}
        if "large" in targets:
            log(f"cloning {LARGE_REPO['name']} (--depth 1)")
            clone = clone_large_repo(workdir)
            info = repo_commit(clone)
            log(f"large repo at {info['commit']} (branch {info['branch']}), "
                f"size {_du_bytes(clone) // (1024 * 1024)} MB")
            cold = []
            for i in range(args.large_runs):
                copy = fresh_copy(clone, workdir / f"large-cold-{i}")
                cold.append(run_cli_scan(copy, ["--no-cache"], f"large cold full #{i + 1}"))
                shutil.rmtree(copy, ignore_errors=True)
            results["sections"]["large_cold_full"] = {
                "target": LARGE_REPO["url"], "repo": {**LARGE_REPO, **info},
                "cache": "cold (--no-cache)",
                "summary": summarize_runs("large", cold), "runs": cold}
            if not args.no_singles:
                for scanner in ("trivy", "semgrep"):
                    log(f"large repo: 1x isolated {scanner}")
                    copy = fresh_copy(clone, workdir / f"large-single-{scanner}")
                    single = run_cli_scan(copy, ["--no-cache", "--scanners", scanner],
                                          f"large isolated {scanner} #1")
                    shutil.rmtree(copy, ignore_errors=True)
                    results["sections"][f"large_single_{scanner}"] = {
                        "target": LARGE_REPO["url"], "repo": {**LARGE_REPO, **info},
                        "cache": "cold (--no-cache)",
                        "summary": summarize_runs("large", [single]), "runs": [single]}
        # Trivy cold-DB (fail-closed) measurement.
        log("trivy cold-DB: hiding cached DB, running trivy-only scan")
        copy = fresh_copy(FIXTURES["clean"], workdir / "trivy-cold-db")
        with HiddenTrivyDb():
            rec = run_cli_scan(copy, ["--no-cache", "--scanners", "trivy"],
                               "trivy cold-DB (no cached DB) #1")
        shutil.rmtree(copy, ignore_errors=True)
        results["sections"]["trivy_cold_db"] = {
            "target": str(FIXTURES["clean"]), "cache": "cold (--no-cache)",
            "trivy_db": "hidden for this run; restored afterwards",
            "summary": summarize_runs("trivy-cold-db", [rec]), "runs": [rec]}
        if args.include_db_download:
            log("trivy DB download: provisioning a fresh DB (network, may be slow)")
            results["sections"]["trivy_db_download"] = measure_trivy_db_download(workdir)
    finally:
        if not args.keep_workdir:
            shutil.rmtree(workdir, ignore_errors=True)

    out_path.write_text(json.dumps(results, indent=2))
    print(f"[bench] results written to {out_path}")
    for key, sec in results["sections"].items():
        s = sec.get("summary")
        if not s:
            continue
        print(f"[bench] {key}: wall median {s['wall_s'].get('median')}s "
              f"(min {s['wall_s'].get('min')}, max {s['wall_s'].get('max')}, "
              f"n={s['wall_s'].get('n')}), findings {s['findings_total']}, "
              f"exit {s['exit_codes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
