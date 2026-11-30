"""Vulnora CLI prototype.

  python -m vulnora_cli scan <path> [--scanners gitleaks,semgrep,trivy,osv-scanner] [--max-workers N] [--scan-timeout SECONDS] [--no-fail-on-error] [--no-cache] [--clear-cache] [--cache-info]
  python -m vulnora_cli report <assessment-id> --project <path>
  python -m vulnora_cli serve [--port 8000]

Local only. No source leaves the machine. Scanner-unavailable is recorded,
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
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulnora_cli.cache import CACHE_DISABLED, Cache, build_cache_keys
from vulnora_cli.checks_nextjs_supabase import run_checks
from vulnora_cli.discovery import discover
from vulnora_cli.normalize import dedupe, sort_findings
from vulnora_cli.report import render_html
from vulnora_cli.scanners import (
    CANONICAL_ORDER, INCOMPLETE_STATUSES, STATUS_OK, ScannerResult,
    choose_temp_dir, resolve_max_workers, resolve_scan_timeout,
    run_all_scanners,
)
from vulnora_cli.store import list_assessments, load_assessment, save_assessment

RULES_DIR = Path(__file__).resolve().parents[2] / "rules"

ISOLATION_WARNING = ("WARNING: Scanner isolation is NOT implemented in this prototype. "
                     "Do not scan arbitrary untrusted repositories.")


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
    print(ISOLATION_WARNING)
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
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
    # Vulnora-owned checks (always run for Next.js/Supabase projects) run as
    # a fifth task in the same pool — pure local file reads, safe to parallelise.
    extra_tasks = {}
    if disc.is_nextjs or disc.is_supabase:
        extra_tasks["vulnora-check"] = lambda: ScannerResult(
            findings=run_checks(root, disc), status=STATUS_OK)
    # Phase 3: build the cache keys once (one tree hash, one version
    # lookup per binary, one Trivy DB read) and pass the Cache into the
    # orchestration, which looks each scanner up before running it.
    # --no-cache disables reads AND writes for this scan.
    cache_keys = build_cache_keys(root, RULES_DIR, disc, _cache) \
        if _cache.enabled else {}
    # Phase 1: scanners run concurrently (ThreadPoolExecutor; the work is in
    # subprocesses). Results come back in canonical scanner order, so dedupe()
    # sees the same input order as the old sequential run. One failed scanner
    # records its error status and yields [], never cancelling the others.
    # Phase 2: results are structured ScannerResults; a cumulative deadline
    # terminates still-running scanner process groups (see scanners.py).
    results = run_all_scanners(
        root, RULES_DIR, wanted=wanted,
        max_workers=resolve_max_workers(getattr(args, "max_workers", None)),
        extra_tasks=extra_tasks, tmpdir=tmp_choice.path,
        total_timeout=total_timeout,
        cache=_cache, cache_keys=cache_keys)
    findings = []
    failed = []
    cache_summary: dict[str, list[str] | bool] = {"hit": [], "miss": [],
                                                  "invalidated": [], "disabled": not _cache.enabled}
    for name in CANONICAL_ORDER:
        if name in results:
            r = results[name]
            findings += r.findings
            line = f"  {name}: {len(r.findings)} findings ({r.status_string()})"
            if r.cached:
                line += " [cached]"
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
    findings = sort_findings(dedupe(findings))
    status_strings = {n: r.status_string() for n, r in results.items()}
    details = {n: r.to_dict() for n, r in results.items()}
    data = save_assessment(root, disc, findings, status_strings, target=str(root),
                           scanner_details=details, incomplete_scanners=failed,
                           cache_summary=cache_summary)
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
    print(f"Stored: {root}/.vulnora/assessments/{data['id']}.json")
    if failed and not getattr(args, "no_fail_on_error", False):
        return 3
    return 0


def cmd_report(args) -> int:
    root = Path(args.project).resolve()
    data = load_assessment(root, args.assessment)
    if not data:
        print(f"error: assessment {args.assessment} not found under {root}/.vulnora/assessments", file=sys.stderr)
        return 2
    outdir = root / ".vulnora" / "reports"
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / f"{data['id']}.json").write_text(json.dumps(data, indent=2))
    (outdir / f"{data['id']}.html").write_text(render_html(data))
    print(f"Report: {outdir}/{data['id']}.html  ({data['summary']['total']} findings)")
    return 0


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
    r = sub.add_parser("report"); r.add_argument("assessment"); r.add_argument("--project", required=True); r.set_defaults(fn=cmd_report)
    v = sub.add_parser("serve"); v.add_argument("--port", type=int, default=8000); v.set_defaults(fn=cmd_serve)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())

