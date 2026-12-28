"""Vulnora CLI prototype.

  python -m vulnora_cli scan <path> [--scanners gitleaks,semgrep,trivy,osv-scanner] [--max-workers N] [--scan-timeout SECONDS] [--no-fail-on-error] [--no-cache] [--clear-cache] [--cache-info]
  python -m vulnora_cli report <assessment-id> --project <path>
  python -m vulnora_cli website-audit URL --authorized [--json] [--fail-on SEVERITY]
  python -m vulnora_cli serve [--port 8000]

Repository scans are local; website-audit makes a single authorized request.
No repository source leaves the machine. Scanner-unavailable is recorded,
never faked. The server binds 127.0.0.1 only — there is no option to bind
another address.

Exit codes for `scan` (Phase 2): 0 = all requested scanners completed
successfully; 2 = invalid invocation or unusable scan environment
(pre-flight failure); 3 = assessment completed but one or more requested
scanners failed — the assessment is still saved, with per-scanner
statuses. --no-fail-on-error restores exit 0 for scripts that need the
old behaviour.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnora_cli import history as history_mod
from vulnora_cli import state as state_mod
from vulnora_cli.cache import CACHE_DISABLED, Cache, build_cache_keys, hash_dir_files
from vulnora_cli.checks_nextjs_supabase import run_checks
from vulnora_cli.discovery import discover
from vulnora_cli.identity import identity_key_id, load_or_create_identity_key
from vulnora_cli.normalize import SEVERITY_ORDER, canonical_merge, dedupe, sort_findings
from vulnora_cli.privacy import redact_text
from vulnora_cli.remediation import RemediationEngine
from vulnora_cli.report import render_html
from vulnora_cli.risk import RiskEngine
from vulnora_cli.sandbox import denied_root_reason, sandbox_summary
from vulnora_cli.scanners import (
    CANONICAL_ORDER, INCOMPLETE_STATUSES, STATUS_OK, ScannerResult,
    choose_temp_dir, resolve_max_workers, resolve_scan_timeout,
    run_all_scanners,
)
from vulnora_cli.store import (
    VulnoraDirError, list_assessments, load_assessment, save_assessment,
    vulnora_dir,
)

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"
FILE_LOCALITY_AUDIT = RULES_DIR / "FILE-LOCALITY-AUDIT.md"

# Phase 9 §4: scanner isolation is enforced by the bubblewrap sandbox
# (see vulnora_cli/sandbox.py and docs/SCANNER-ISOLATION.md). The old
# unconditional warning is replaced by a live probe result, printed at
# the start of every scan: sandbox active, sandbox unavailable (scanners
# then fail closed to `unavailable`), or the dev-only unsafe mode
# (VULNORA_UNSAFE_NO_SANDBOX=1). The dashboard still carries its own
# warning text until the web workstream updates it (see the doc).
ISOLATION_WARNING = ("WARNING: Scanner isolation is NOT implemented in this prototype. "
                     "Do not scan arbitrary untrusted repositories.")

# Phase 8 Milestone 3: machine-readable progress lines. The server runs
# the CLI as a subprocess and parses lines with this prefix to drive
# live per-scanner progress; everything else on stdout is human text.
# The detail field is redacted before printing, exactly like the
# server's stdout tail. A consumer must ignore lines without the
# prefix — the prefix is the whole contract.
PROGRESS_PREFIX = "VULNORA-PROGRESS "


def _cli_progress(event: dict) -> None:
    """Print one progress event as a single machine-readable line.

    The event dict comes from scanners.run_all_scanners; only the
    detail string can carry project content, and it is redacted here
    before it reaches stdout."""
    event = dict(event)
    if event.get("detail"):
        event["detail"] = redact_text(str(event["detail"]))
    print(PROGRESS_PREFIX + json.dumps(event), flush=True)


def _semgrep_audit_ok(rules_dir: Path) -> bool:
    """D6 gate: scoped Semgrep only when the rule pack matches the hash
    recorded in rules/FILE-LOCALITY-AUDIT.md (pack-hash: <sha256>).
    A missing audit file, an unparsable hash, or any pack change forces
    a full Semgrep scan until the audit is re-run and re-recorded."""
    try:
        text = (Path(rules_dir) / "FILE-LOCALITY-AUDIT.md").read_text()
    except OSError:
        return False
    m = re.search(r"pack-hash:\s*([0-9a-f]{64})", text)
    if not m:
        return False
    return m.group(1) == hash_dir_files(Path(rules_dir))


def _print_cache_info(cache: Cache) -> None:
    """Print --cache-info output: entry count, size, format, scanners,
    last activity."""
    info = cache.info()
    print(f"Cache directory: {info['directory']}")
    print(f"Format version: {info['format_version']}")
    print(f"Entries: {info['entry_count']}  Size: {info['total_bytes']} bytes")
    print(f"OSV TTL: {info['osv_ttl_hours']:g} hours")
    if info["by_scanner"]:
        print("By scanner: " + ", ".join(f"{s}={n}" for s, n in sorted(info["by_scanner"].items())))
    print(f"Last cache activity: {info['last_activity'] or 'none'}")
    for e in info["entries"]:
        print(f"  {e['scanner']}: key {e['key']}…  {e['findings']} findings  "
              f"{e['bytes']} bytes  created {e['created_at']}")


def cmd_scan(args) -> int:
    # Phase 9 §4: print the live sandbox status (probe runs once, cached
    # for the scan). The warning stays — in its accurate form — whenever
    # the sandbox is unavailable or unsafe mode is on.
    print(sandbox_summary())
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2
    # Phase 9 H2: refuse a scan root that contains (or lies within) a
    # denied directory (/etc, /proc, /sys, /dev, /root, ~/.ssh,
    # ~/.gnupg, ~/.aws — same list as server/app.py _check_target).
    # The sandbox binds the whole tree read-only, so scanning an
    # ancestor of ~/.ssh would bind the keys along with the project.
    reason = denied_root_reason(root)
    if reason is not None:
        print(f"error: refusing to scan: {reason}", file=sys.stderr)
        return 2
    # Phase 9 H3: reject a symlinked / redirected .vulnora BEFORE any
    # writes — Cache creation below is the first write (it mkdirs
    # .vulnora/cache), and identity/history/state/assessment writes
    # all re-validate through vulnora_dir as defence-in-depth.
    try:
        vulnora_dir(root)
    except VulnoraDirError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    # Phase 3 cache controls that do not scan: --clear-cache removes the
    # project's local cache and exits; --cache-info prints statistics
    # and exits. Both run before discovery/pre-flight.
    _cache = Cache(root, enabled=not getattr(args, "no_cache", False))
    if getattr(args, "clear_cache", False):
        n = _cache.clear()
        print(f"Cache cleared: {n} entries removed from {root}/.vulnora/cache/")
        return 0
    if getattr(args, "cache_info", False):
        _print_cache_info(_cache)
        return 0
    disc = discover(root)
    print(f"Discovered: frameworks={disc.frameworks or ['none']} "
          f"nextjs={disc.is_nextjs} supabase={disc.is_supabase} "
          f"routes={len(disc.routes)} actions={len(disc.server_actions)} "
          f"migrations={len(disc.migration_files)}")
    # Phase 2 pre-flight: temp directory + free space, BEFORE any scanner
    # runs. A missing scanner binary is NOT a pre-flight failure — the
    # runners record that scanner `unavailable` and the rest still run.
    tmp_choice, pre_err = choose_temp_dir(root)
    if tmp_choice is None:
        print(f"error: unusable scan environment: {pre_err}", file=sys.stderr)
        return 2
    print(f"Temp directory: {tmp_choice.path} ({tmp_choice.source})")
    total_timeout = resolve_scan_timeout(getattr(args, "scan_timeout", None))
    wanted = set(args.scanners.split(",")) if args.scanners else {"gitleaks", "semgrep", "trivy", "osv-scanner"}
    # Phase 4: project identity (D1) and the change-detection baseline
    # (§8). The snapshot is taken BEFORE the scanners run; the scanners
    # only write under .vulnora/, which discovery skips, so the tree
    # they see is the tree snapshotted here.
    project_id = history_mod.project_id_for(root)
    change_summary: dict = {"added": [], "modified": [], "deleted": [],
                            "renamed": [], "scanners_invalidated": [],
                            "fallback_full_scan": False, "fallback_reason": None}
    prev_state = None
    try:
        prev_state, state_status = state_mod.load_state(root)
    except Exception:
        prev_state, state_status = None, "corrupt"
    fallback_reason: str | None = None
    if prev_state is None:
        fallback_reason = ("no-prior-state" if state_status == "missing"
                           else "corrupt-state")
    elif prev_state.get("project_id") != project_id:
        fallback_reason = "project-identity-mismatch"
    current_snapshot: dict[str, str] | None = None
    if fallback_reason is None:
        try:
            current_snapshot = state_mod.snapshot(root)
        except OSError:
            fallback_reason = "hashing-failure"
    if fallback_reason is None and prev_state is not None and current_snapshot is not None:
        change_summary.update(state_mod.diff(prev_state["files"], current_snapshot))
    if fallback_reason is not None:
        change_summary["fallback_full_scan"] = True
        change_summary["fallback_reason"] = fallback_reason
    # Phase 5 Stage 2 (PD-11): load the project's identity key ONCE per
    # scan, before run_all_scanners, and pass it to the scanner parsers
    # and run_checks so every finding in this scan uses the same key.
    # Warnings are printed visibly; key material is never printed.
    # A key problem never fails the scan (load returns an ephemeral key
    # with a warning in that case).
    identity_key, identity_warnings = load_or_create_identity_key(root)
    for w in identity_warnings:
        print(w)
    # Vulnora-owned checks (always run for Next.js/Supabase projects) run as
    # a fifth task in the same pool — pure local file reads, safe to parallelise.
    extra_tasks = {}
    if disc.is_nextjs or disc.is_supabase:
        extra_tasks["vulnora-check"] = lambda: ScannerResult(
            findings=run_checks(root, disc, identity_key=identity_key), status=STATUS_OK)
    # Phase 3: build the cache keys once (one tree hash, one version
    # lookup per binary, one Trivy DB read) and pass the Cache into the
    # orchestration, which looks each scanner up before running it.
    # --no-cache disables reads AND writes for this scan. The identity
    # key fingerprint is part of the key material (PD-11): re-keying
    # invalidates all cache entries.
    cache_keys = build_cache_keys(root, RULES_DIR, disc, _cache,
                                  identity_key_id=identity_key_id(identity_key)) \
        if _cache.enabled else {}
    # Keep the pre-scoping keys for state.json: the scoped run still
    # used the rules, and state records the run's inputs.
    cache_keys_for_state = dict(cache_keys)
    # Phase 4 (D6): scoped Semgrep ONLY if all of: no fallback, the
    # audited rule pack is unchanged, and changed+added files are
    # non-empty. Scoped targets are the changed + added files
    # (repo-relative). Otherwise Semgrep runs full. An audit failure is
    # itself a full-scan fallback (reason "semgrep-scope-audit", §14f).
    semgrep_targets: list[str] | None = None
    if fallback_reason is None:
        changed_added = sorted(set(change_summary["added"]) | set(change_summary["modified"]))
        if not changed_added:
            pass  # nothing changed: full Semgrep (usually a cache hit)
        elif not _semgrep_audit_ok(RULES_DIR):
            change_summary["fallback_full_scan"] = True
            change_summary["fallback_reason"] = "semgrep-scope-audit"
        elif "semgrep" in wanted:
            semgrep_targets = changed_added
            cache_keys["semgrep"] = None  # scoped results are never cached
    # Phase 1: scanners run concurrently (ThreadPoolExecutor; the work is in
    # subprocesses). Results come back in canonical scanner order, so dedupe()
    # sees the same input order as the old sequential run. One failed scanner
    # records its error status and yields [], never cancelling the others.
    # Phase 2: results are structured ScannerResults; a cumulative deadline
    # terminates still-running scanner process groups (see scanners.py).
    # semgrep_targets is passed only when set, so the run_all_scanners
    # call seam keeps its old signature for the common (full) path.
    scan_kwargs: dict = {}
    if semgrep_targets is not None:
        scan_kwargs["semgrep_targets"] = semgrep_targets
    results = run_all_scanners(
        root, RULES_DIR, wanted=wanted,
        max_workers=resolve_max_workers(getattr(args, "max_workers", None)),
        extra_tasks=extra_tasks, tmpdir=tmp_choice.path,
        total_timeout=total_timeout,
        cache=_cache, cache_keys=cache_keys,
        identity_key=identity_key,
        progress_cb=_cli_progress,
        **scan_kwargs)
    findings = []
    failed = []
    cache_summary: dict[str, list[str] | bool] = {"hit": [], "miss": [],
                                                  "invalidated": [], "disabled": not _cache.enabled}
    for name in CANONICAL_ORDER:
        if name in results:
            r = results[name]
            findings += r.findings
            # Phase 9: the status string can carry a scanner detail with
            # secret-shaped content — redact before printing (the
            # persisted copy is re-redacted again at save time).
            line = redact_text(f"  {name}: {len(r.findings)} findings ({r.status_string()})")
            if r.cached:
                line += " [cached]"
            if r.scoped:
                line += " [scoped]"
            if r.retries:
                line += f" [retries: {r.retries}]"
            line += f" [{r.duration_s:.1f}s]"
            print(line)
            if r.status in INCOMPLETE_STATUSES:
                failed.append(name)
            if _cache.enabled:
                cache_summary[r.cache_status].append(name)  # type: ignore[attr-defined]
    if _cache.enabled:
        print("Cache: " + ", ".join(
            f"{len(cache_summary[s])} {s}" for s in ("hit", "miss", "invalidated")))
    # Scanners whose cache entry was invalidated this run (§8).
    change_summary["scanners_invalidated"] = sorted(
        n for n, r in results.items() if r.cache_status == "invalidated")
    findings = sort_findings(dedupe(findings))
    # Phase 5 Stage 5 (PD-1/PD-2/PD-3): L2 canonical pass — merge L1
    # findings that describe one underlying issue (service-role,
    # dependency aliases, secrets) and link related findings into
    # groups without merging (RLS). Runs after L1 dedupe, before
    # apply_scan. Stage 6 (PD-6): apply_scan runs the id_aliases
    # migration for canonical findings, so the first Stage 6 scan
    # shows each canonical finding as `existing` (first_seen backfilled
    # to the earliest member first_seen) and its old member ids as
    # superseded, never as resolved. Totals are unaffected by that
    # (51 expected on the vulnerable fixture).
    findings, finding_groups = canonical_merge(findings)
    findings = sort_findings(findings)
    # Phase 7: deterministic risk assessment, computed AFTER the L1
    # dedupe + L2 canonical merge (one risk record per canonical
    # finding, from the union of member evidence) and BEFORE
    # apply_scan, so the history record stores it. Post-merge like
    # Phase 6 remediation; never cached (cache stores per-scanner L1
    # findings only), so warm and --no-cache scans compute it from the
    # same inputs and agree apart from the computed_at timestamp.
    # Risk never changes identity, lifecycle, disposition or
    # remediation state. Scanner results are passed so a partial scan
    # is flagged coverage_limited instead of silently lowering risk.
    _risk_engine = RiskEngine(root, discovery=disc, scanner_results=results)
    _risk_engine.attach_all(findings)
    status_strings = {n: r.status_string() for n, r in results.items()}
    details = {n: r.to_dict() for n, r in results.items()}
    # Phase 4: lifecycle/history under the history lock (apply_scan
    # handles backfill / corrupt-history recovery / project-id mismatch
    # and returns the enriched findings, the resolved array, and the
    # lifecycle summary). `wanted` for coverage is the requested
    # scanners plus vulnora-check when it ran (the --scanners filter
    # never names it, but it always runs whole when applicable).
    aid = uuid.uuid4().hex[:12]
    coverage_wanted = set(wanted)
    if "vulnora-check" in results:
        coverage_wanted.add("vulnora-check")
    scan = history_mod.apply_scan(root, project_id, aid, findings, results,
                                  coverage_wanted, semgrep_targets)
    for warning in scan["warnings"]:
        print(f"WARNING: {warning}")
    # Phase 6 (Stages 2-5): structured remediation, computed AFTER the
    # L1 dedupe + L2 canonical merge and AFTER apply_scan, on the final
    # findings (and on resolved findings carried in the assessment).
    # Post-merge so each canonical finding gets exactly ONE remediation
    # from the union of member evidence; post-apply_scan so PD-13
    # member_coverage is available for the verification downgrade.
    # Cache entries store per-scanner L1 findings and never carry
    # remediation_detail, so warm and --no-cache scans compute it from
    # the same inputs and agree (see remediation.py). The registry
    # existence check is best-effort and never changes the verification
    # state; disable it with VULNORA_REGISTRY_CHECK=0.
    _engine = RemediationEngine(root)
    _engine.attach_all(findings)
    if scan["resolved"]:
        _engine.attach_all(scan["resolved"])
    # Phase 7: resolved findings rebuilt from history already carry
    # the risk stored on their record; only_missing=True computes a
    # fresh assessment for pre-Phase-7 records that have none, and
    # never overwrites a stored one.
    if scan["resolved"]:
        _risk_engine.attach_all(scan["resolved"], only_missing=True)
    semgrep_scoped = bool(semgrep_targets) and "semgrep" in results \
        and bool(results["semgrep"].scoped)
    scan_mode = "incremental" if semgrep_scoped else "full"
    if scan["recovery_happened"]:
        # Corrupt history falls back to full-scan semantics (§14c);
        # the assessment records "full" with the reason set.
        scan_mode = "full"
        if not change_summary["fallback_full_scan"]:
            change_summary["fallback_full_scan"] = True
            change_summary["fallback_reason"] = "corrupt-history"
    data = save_assessment(root, disc, findings, status_strings, target=str(root),
                           scanner_details=details, incomplete_scanners=failed,
                           cache_summary=cache_summary, aid=aid,
                           project_id=project_id, assessment_type="repository",
                           previous_assessment_id=scan["previous_assessment_id"],
                           scan_mode=scan_mode, change_summary=change_summary,
                           lifecycle_summary=scan["lifecycle_summary"],
                           resolved=scan["resolved"],
                           finding_groups=finding_groups,
                           history_recovery=scan["history_recovery"])
    # Phase 4: state.json is written AFTER a successful assessment save
    # (exit 0 or 3 — this point is only reached on those paths), under
    # the history lock. A state-save failure warns but never fails the
    # scan; the next run simply falls back to a full scan.
    try:
        new_state = state_mod.build_state(root, project_id, aid, cache_keys_for_state, disc)
        with history_mod.acquire_history_lock(root):
            state_mod.save_state(root, new_state)
    except Exception as e:
        print(f"WARNING: could not write state.json ({e}); next scan will "
              f"fall back to a full scan.")
    by_sev = data["summary"]["by_severity"]
    summary = (f"Assessment {data['id']}: {len(findings)} findings "
               f"(critical={by_sev['critical']} high={by_sev['high']} medium={by_sev['medium']} low={by_sev['low']} info={by_sev['info']})")
    if failed:
        # Never print a clean summary when coverage is incomplete: the
        # warning comes first and the summary is marked PARTIAL.
        print(f"WARNING: {len(failed)} of {len(results)} scanners failed. "
              f"Results are incomplete. Review scanner_status.")
        print(summary + f" — PARTIAL: {', '.join(failed)} failed")
    else:
        print(summary)
    ls = scan["lifecycle_summary"]
    print(f"Lifecycle: new={ls['new']} existing={ls['existing']} "
          f"resolved={ls['resolved']} reappeared={ls['reappeared']} "
          f"coverage_gap={ls['coverage_gap']} (scan_mode={scan_mode})")
    if scan["history_recovery"]:
        print(f"WARNING: history recovery: {scan['history_recovery']['warning']}")
    print(f"Stored: {root}/.vulnora/assessments/{data['id']}.json")
    if failed and not getattr(args, "no_fail_on_error", False):
        return 3
    return 0


def cmd_history_acknowledge_recovery(args) -> int:
    """vulnora history acknowledge-recovery — the narrow exception to
    PATCH-only disposition writes (§7.3/§14d).

    PATCH is the ordinary disposition write path; this command exists
    exclusively to explicitly recover an unrecoverable "unknown"
    disposition after corrupt-history recovery; it is not a general
    status-management command; all ordinary disposition changes go
    through PATCH.
    """
    root = Path(args.project).resolve()
    try:
        record = history_mod.acknowledge_recovery(
            root, args.finding, args.status)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"error: could not acknowledge recovery: {e}", file=sys.stderr)
        return 2
    print(f"Recovery acknowledged for finding {args.finding}: disposition "
          f"set to {record['disposition']} (was 'unknown').")
    return 0


def cmd_history_remediation_state(args) -> int:
    """vulnora history remediation-state — set one canonical finding's
    human remediation state (Phase 6 Stage 6).

    Acquires the history lock, resolves old member ids through
    id_aliases to the canonical record, validates the transition
    against the final transition table, writes history.json atomically
    first, and reports the resolved canonical id. Same-state is a
    no-op (exit 0, no write, no history event). Any other invalid
    transition, unknown state, or missing finding is a clear error
    with a non-zero exit and no write. A scan never overwrites this
    state (see history.apply_scan); the only scan-driven change is
    completed -> reopened on reappearance."""
    root = Path(args.project).resolve()
    try:
        result = history_mod.apply_remediation_state(
            root, args.finding, args.state, note=args.note)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except Exception as e:
        print(f"error: could not set remediation state: {e}", file=sys.stderr)
        return 2
    if not result["changed"]:
        print(f"Remediation state for finding {result['finding_id']} is "
              f"already {result['remediation_state']} (no change).")
    else:
        print(f"Remediation state for finding {result['finding_id']} set "
              f"to {result['remediation_state']}.")
    if "resolved_from" in result:
        print(f"(resolved from old member id {result['resolved_from']})")
    return 0


def cmd_report(args) -> int:
    root = Path(args.project).resolve()
    try:
        data = load_assessment(root, args.assessment)
    except VulnoraDirError as e:
        # Phase 9 H3: load_assessment validates .vulnora before reading
        # through it — report the redirection instead of trace-backing.
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not data:
        print(f"error: assessment {args.assessment} not found under {root}/.vulnora/assessments", file=sys.stderr)
        return 2
    outdir = root / ".vulnora" / "reports"
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / f"{data['id']}.json").write_text(json.dumps(data, indent=2))
    (outdir / f"{data['id']}.html").write_text(render_html(data))
    print(f"Report: {outdir}/{data['id']}.html  ({data['summary']['total']} findings)")
    return 0


def cmd_website_audit(args) -> int:
    from vulnora_cli.website.audit import audit_website
    from vulnora_cli.website.report import WebsiteAuditReport

    try:
        try:
            raw = audit_website(args.url, authorized=args.authorized)
        except ValueError:
            detail = ("Use an allowed public HTTP or HTTPS URL on its default port, without credentials, query or fragment."
                      if args.authorized else "Confirm you own this deployment or have permission to audit it.")
            print(f"error: {detail}", file=sys.stderr)
            return 2
        report = WebsiteAuditReport.for_request(raw, args.url).model_dump()
    except Exception:
        # Never print evidence, exception text or a traceback if the engine or
        # its report contract fails. There is no trustworthy report to print.
        print("error: website audit could not produce a report", file=sys.stderr)
        return 3
    findings = report["findings"]
    threshold = args.fail_on
    complete = report["status"] == "complete"
    matched = (sum(1 for item in findings if SEVERITY_ORDER[item["severity"]] <= SEVERITY_ORDER[threshold])
               if threshold and complete else 0)
    if args.json:
        # A threshold changes only the process status, never the reported evidence.
        print(json.dumps(report, indent=2))
    else:
        print(f"Website audit: {report['target']} ({report['status']})")
        print(f"Checked at: {report['checked_at']} (single response; target shown as origin only)")
        if report["http_status"] is not None:
            print(f"HTTP status: {report['http_status']}")
        if findings:
            counts = {level: sum(f["severity"] == level for f in findings) for level in SEVERITY_ORDER}
            tally = ", ".join(f"{level}: {n}" for level, n in counts.items() if n)
            print(f"Findings: {len(findings)} ({tally})")
        elif complete:
            print("Findings: 0 (no concerns observed by these passive checks on this response)")
        else:
            print("Findings: 0 (coverage is incomplete; this is not a clean result)")
        for finding in findings:
            print(f"  [{finding['severity']}] {finding['title']} ({finding['rule_id']})")
            print(f"    Evidence ({finding['confidence']}): {finding['evidence']}")
            print(f"    Fix: {finding['remediation']}")
        print("Coverage:")
        for row in report["coverage"]:
            print(f"  {row['check']} ({row['status']}): {row['detail']}")
        print("Limits:")
        for limit in report["limitations"]:
            print(f"  {limit}")
        if threshold:
            if complete:
                print(f"Finding threshold: {threshold} or higher; {matched} matching finding(s).")
            else:
                print("Finding threshold not evaluated: coverage is incomplete.")
    if not complete:
        return 3
    return 1 if matched else 0


def cmd_serve(args) -> int:
    import uvicorn
    server_dir = Path(__file__).resolve().parents[2] / "server"
    sys.path.insert(0, str(server_dir))
    # Loopback only by construction: no --host option exists, so no code
    # path in this prototype can bind any address other than 127.0.0.1.
    uvicorn.run("app:app", host="127.0.0.1", port=args.port, reload=False)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="vulnora", description="Vulnora prototype — local-first security auditing")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("path"); s.add_argument("--scanners", default="")
    s.add_argument("--max-workers", type=int, default=None,
                   help="max concurrent scanners (1-8; default 4, or VULNORA_MAX_WORKERS)")
    s.add_argument("--scan-timeout", type=int, default=None,
                   help="cumulative scan timeout in seconds (default 600, or VULNORA_SCAN_TIMEOUT); "
                        "still-running scanner processes are terminated at the deadline")
    s.add_argument("--no-fail-on-error", action="store_true",
                   help="exit 0 even when a scanner fails (default: exit 3 on incomplete coverage)")
    s.add_argument("--no-cache", action="store_true",
                   help="disable the scanner cache for this scan: no cache reads or writes")
    s.add_argument("--clear-cache", action="store_true",
                   help="delete the project's local scanner cache (.vulnora/cache/) and exit without scanning")
    s.add_argument("--cache-info", action="store_true",
                   help="print cache statistics for this project and exit without scanning")
    s.set_defaults(fn=cmd_scan)
    w = sub.add_parser("website-audit", allow_abbrev=False,
                       help="inspect one public deployment response with permission")
    w.add_argument("url", help="public HTTP(S) URL, without credentials, query or fragment")
    w.add_argument("--authorized", action="store_true",
                   help="confirm that you own the deployment or have permission to audit it")
    w.add_argument("--json", action="store_true", help="print the redacted report as JSON")
    w.add_argument("--fail-on", choices=tuple(SEVERITY_ORDER), metavar="SEVERITY",
                   help="on complete coverage, exit 1 if any finding meets or exceeds the threshold "
                        "(info, low, medium, high, critical); default 0. Incomplete coverage always exits 3")
    w.set_defaults(fn=cmd_website_audit)
    r = sub.add_parser("report"); r.add_argument("assessment"); r.add_argument("--project", required=True); r.set_defaults(fn=cmd_report)
    v = sub.add_parser("serve"); v.add_argument("--port", type=int, default=8000); v.set_defaults(fn=cmd_serve)
    # Phase 4 (§7.3/§14d): the single narrow CLI exception to PATCH-only
    # disposition writes. PATCH is the ordinary disposition write path;
    # this command exists exclusively to explicitly recover an
    # unrecoverable "unknown" disposition after corrupt-history recovery;
    # it is not a general status-management command; all ordinary
    # disposition changes go through PATCH.
    h = sub.add_parser("history", description="History recovery operations. PATCH is the ordinary disposition write path; 'history acknowledge-recovery' exists exclusively to explicitly recover an unrecoverable 'unknown' disposition after corrupt-history recovery; it is not a general status-management command; all ordinary disposition changes go through PATCH.")
    hsub = h.add_subparsers(dest="history_cmd", required=True)
    ha = hsub.add_parser("acknowledge-recovery", description="Explicitly re-set an unrecoverable 'unknown' disposition after corrupt-history recovery. PATCH is the ordinary disposition write path; this command exists exclusively to explicitly recover an unrecoverable 'unknown' disposition after corrupt-history recovery; it is not a general status-management command; all ordinary disposition changes go through PATCH.")
    ha.add_argument("--project", required=True, help="project root path")
    ha.add_argument("--finding", required=True, help="finding id (16 hex characters)")
    ha.add_argument("--status", required=True,
                    choices=["acknowledged", "false-positive", "resolved", "open"],
                    help="disposition to set (never 'unknown')")
    ha.set_defaults(fn=cmd_history_acknowledge_recovery)
    # Phase 6 Stage 6: human remediation-state write path (CLI twin of
    # PATCH /api/assessments/{aid}/findings/{fid}/remediation-state).
    # Same transition table, same alias resolution, same no-op rule.
    hr = hsub.add_parser("remediation-state", description="Set a finding's human remediation state (not_started | in_progress | completed | dismissed | reopened). Old member ids resolve to the canonical finding. A rescan never overwrites this state; the only scan-driven change is completed -> reopened when a completed finding reappears.")
    hr.add_argument("--project", required=True, help="project root path")
    hr.add_argument("--finding", required=True, help="finding id (16 hex characters; an old member id resolves to its canonical finding)")
    hr.add_argument("--state", required=True,
                    choices=["not_started", "in_progress", "completed", "dismissed", "reopened"],
                    help="remediation state to set")
    hr.add_argument("--note", default=None, help="optional note recorded with the state-change event")
    hr.set_defaults(fn=cmd_history_remediation_state)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())

