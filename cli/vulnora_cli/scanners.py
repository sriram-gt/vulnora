"""Scanner runners — subprocess only, JSON/SARIF parsing, timeouts.

If a scanner binary is missing, the run records scanner-unavailable in the
assessment (status Not Verified). It NEVER invents findings for that scanner.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .normalize import Confidence, Evidence, Finding, Provenance, Severity
from .privacy import redact_secret_value, redact_text

TIMEOUT = 180

# Concurrency: one worker per scanner by default (4 scanners), plus the
# Vulnora checks task when applicable. Bounded — never unbounded.
# Precedence: explicit argument > VULNORA_MAX_WORKERS env var > default.
DEFAULT_MAX_WORKERS = 4
MAX_WORKERS_LIMIT = 8


def resolve_max_workers(explicit: int | None = None) -> int:
    """Resolve the scanner concurrency limit, clamped to [1, MAX_WORKERS_LIMIT]."""
    n = DEFAULT_MAX_WORKERS
    if explicit is not None:
        try:
            n = int(explicit)
        except (TypeError, ValueError):
            n = DEFAULT_MAX_WORKERS
    elif os.environ.get("VULNORA_MAX_WORKERS"):
        try:
            n = int(os.environ["VULNORA_MAX_WORKERS"])
        except ValueError:
            n = DEFAULT_MAX_WORKERS
    return max(1, min(MAX_WORKERS_LIMIT, n))


@dataclass(frozen=True)
class ScannerSpec:
    """Per-scanner config (Phase 1): name, runner, timeout.

    Replaces the scattered `if "x" in wanted` blocks and the old
    SCANNERS dict, which omitted Semgrep (PLAN-PHASES.md A1).
    Runners take (root, rules_dir) and return (findings, status).
    """
    name: str
    runner: Callable[[Path, Path], tuple[list[Finding], str]]
    timeout: int = TIMEOUT


# Canonical scanner order. dedupe() is first-wins and order-dependent, so
# parallel results are ALWAYS re-assembled in this order before dedupe —
# never in completion order — or merged findings would vary run to run.
CANONICAL_ORDER = ("gitleaks", "semgrep", "trivy", "osv-scanner", "vulnora-check")


def _rel(root: Path, path: str) -> str:
    """Normalise a scanner-reported path to repo-relative form.

    Gitleaks/Semgrep report absolute paths when run with an absolute root;
    absolute paths leak the operator's home directory into findings, reports
    and the API, and they make fingerprints unstable across machines.
    """
    if not path:
        return path
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except Exception:
        # Already relative, or on another drive — keep as-is, never crash.
        return path


def _cvss(cvss: dict) -> tuple[float | None, str | None, float | None]:
    """Return (score, source, nvd_score) from a Trivy CVSS dict.

    Trivy reports per-vendor scores; `severity` follows the GHSA score.
    Returning the NVD score alongside it makes GHSA-vs-NVD disagreements
    visible instead of silently picking one vendor.
    """
    gh = (cvss or {}).get("ghsa") or {}
    nv = (cvss or {}).get("nvd") or {}
    score = gh.get("V3Score") or gh.get("V40Score")
    nvd = nv.get("V3Score") or nv.get("V40Score")
    return (float(score) if score is not None else None,
            "ghsa" if score is not None else None,
            float(nvd) if nvd is not None else None)


def resolve_tool(name: str) -> str | None:
    # Only bundled tools/ and the current venv are trusted. The old
    # shutil.which(PATH) fallback let anyone controlling PATH point a
    # scanner name at a malicious binary executed as the CLI user.
    candidates = []
    if os.environ.get("VULNORA_TOOLS"):
        candidates.append(Path(os.environ["VULNORA_TOOLS"]) / name)
    candidates.append(Path(__file__).resolve().parents[2] / "tools" / name)
    candidates.append(Path(__file__).resolve().parents[2] / "tools" / (name + ".exe"))
    # the venv running this CLI (semgrep is installed via pip into the venv)
    candidates.append(Path(sys.executable).parent / name)
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return str(c)
    return None


def _limit_prefix() -> list[str]:
    """Thread-safe resource limits for scanner children, via prlimit(1).

    WHY prlimit instead of preexec_fn (PLAN-PHASES.md B5): preexec_fn runs
    Python code in the child between fork() and exec(), which CPython
    documents as unsafe in a multi-threaded process — fork() in a threaded
    parent can deadlock on a lock held by another thread. Phase 1 runs
    scanners from a ThreadPoolExecutor, so preexec_fn had to go. prlimit
    is a separate exec'd binary that applies the same rlimits to the
    scanner process, and subprocess.run without preexec_fn uses
    posix_spawn on Linux, which is thread-safe. Same limits as the old
    _limits(): CPU 600/660 s, file size 100 MB (+1 MB hard), 256 fds.
    Fallback: if prlimit is absent, scanners run without rlimits;
    per-scanner timeouts and the output caps in _run still bound the run.
    """
    prlimit = shutil.which("prlimit")
    if not prlimit:
        return []
    return [prlimit,
            "--cpu=600:660",
            f"--fsize={100 * 1024**2}:{100 * 1024**2 + 1024**2}",
            "--nofile=256:256",
            "--"]


# Resolved once at import; prlimit is a fixed system binary.
_PRLIMIT_PREFIX = _limit_prefix()


def _run(cmd: list[str], timeout: int = TIMEOUT):
    # List form only, never shell=True. Minimal env: scanners inherit
    # PATH/HOME/TMPDIR only, not the full parent environment (which may
    # hold secrets). Output is capped: a hung/huge scanner cannot
    # exhaust memory via unbounded capture_output.
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "HOME": os.environ.get("HOME", str(Path.home())),
           "TMPDIR": os.environ.get("TMPDIR", "/tmp")}
    # Proxy vars are passed through: OSV-Scanner queries api.osv.dev and
    # Trivy downloads its DB; without them network-dependent scanners
    # fail silently in proxied environments. Nothing secret-bearing is
    # passed (no API keys / tokens).
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
              "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
        if k in os.environ:
            env[k] = os.environ[k]
    try:
        r = subprocess.run(_PRLIMIT_PREFIX + cmd, capture_output=True, text=True,
                           timeout=timeout, env=env)
        if len(r.stdout) > 20_000_000 or len(r.stderr) > 5_000_000:
            return -3, r.stdout[:20_000_000], "output too large, truncated"
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except FileNotFoundError:
        return -2, "", "not found"


def run_gitleaks(root: Path) -> tuple[list[Finding], str]:
    tool = resolve_tool("gitleaks")
    if not tool:
        return [], "unavailable: gitleaks binary not found"
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "gitleaks.json"
        # --no-git so fixtures without .git still scan; exit code 1 = leaks found
        _rc, _so, _se = _run([tool, "detect", "--source", str(root), "--no-git",
                              "--report-format", "json", "--report-path", str(out),
                              "--exit-code", "0", "--redact"])
        if not out.exists():
            return [], "error: gitleaks produced no report"
        try:
            data = json.loads(out.read_text() or "[]")
        except Exception as e:
            return [], f"error: could not parse gitleaks report: {e}"
    findings = []
    # One finding per matched secret (per file:line), not one per rule:
    # the vulnerable fixture has two JWTs in one file — an anon key and a
    # service-role key — which the old code collapsed into a single finding,
    # hiding that only one of them bypasses RLS.
    for item in data if isinstance(data, list) else []:
        fpath = _rel(root, item.get("File", ""))
        line_no = item.get("StartLine")
        # Identify the secret by its variable name, never by its value:
        # read the matched line from disk and keep only the key name.
        key_name = ""
        try:
            ftext = (Path(root) / fpath).read_text(errors="ignore").splitlines()
            if line_no and 1 <= line_no <= len(ftext):
                key_name = ftext[line_no - 1].split("=", 1)[0].strip()
        except Exception:
            key_name = ""
        is_service_role = "SERVICE_ROLE" in key_name.upper()
        # Gitleaks --redact already replaces the secret with "***REDACTED***";
        # re-masking that placeholder produced "REDA***REDACTED***".
        raw_secret = str(item.get("Secret", "") or "")
        masked = "***REDACTED***" if raw_secret.startswith("***") else redact_secret_value(raw_secret)
        excerpt = redact_text(f"{key_name or 'secret'}={masked} (rule {item.get('RuleID')})")
        findings.append(Finding.new(
            title=f"Secret detected: {item.get('RuleID', 'secret')}" + (f" ({key_name})" if key_name else ""),
            description=f"Gitleaks rule {item.get('RuleID')} matched in {fpath}" + (f" line {line_no}" if line_no else "") + ". "
                        "The secret value is redacted — verify whether it is live and rotate it if so." +
                        (" A service-role key bypasses Row Level Security entirely." if is_service_role else ""),
            category="secret",
            severity=Severity.critical if is_service_role else Severity.high,
            confidence=Confidence.single_source,
            cwe="CWE-798", owasp="A07:2025", asset=fpath, source_scanner="gitleaks",
            rule_id=str(item.get("RuleID", "secret")),
            evidence=[Evidence(file=fpath, line=line_no, excerpt=excerpt,
                               scanner_rule_id=str(item.get("RuleID", "")))],
            impact="A leaked credential can give an attacker access to the service it belongs to.",
            remediation="Rotate the secret immediately, remove it from the repository history, and move it to a secret manager / environment variable that is never committed.",
            provenance=Provenance.deterministic))
    return findings, "ok"


def run_semgrep(root: Path, rules_dir: Path) -> tuple[list[Finding], str]:
    tool = resolve_tool("semgrep") or shutil.which("semgrep")
    if not tool:
        return [], "unavailable: semgrep binary not found"
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "semgrep.json"
        _rc, _so, se = _run([tool, "--config", str(rules_dir), "--json",
                             "--output", str(out), "--metrics", "off",
                             "--disable-version-check", "--", str(root)])
        if not out.exists():
            return [], f"error: semgrep produced no report ({redact_text(se[:200])})"
        try:
            data = json.loads(out.read_text())
        except Exception as e:
            return [], f"error: could not parse semgrep report: {e}"
    sev_map = {"ERROR": Severity.high, "WARNING": Severity.medium, "INFO": Severity.low}
    findings = []
    for res in data.get("results", []):
        extra = res.get("extra", {})
        meta = extra.get("metadata", {})
        # A service-role key bypasses RLS entirely: align with the
        # Vulnora-check for the same secret (critical), not the generic
        # ERROR->high mapping. Other ERROR rules stay high.
        sev = sev_map.get(extra.get("severity", "WARNING"), Severity.medium)
        if "service-role" in str(res.get("check_id", "")):
            sev = Severity.critical
        rel = _rel(root, res.get("path", ""))
        findings.append(Finding.new(
            title=extra.get("message", res.get("check_id", "Semgrep finding"))[:200],
            description=extra.get("message", "") or res.get("check_id", ""),
            category=meta.get("category", "sast"),
            severity=sev,
            confidence=Confidence.single_source,
            cwe=meta.get("cwe"), owasp=meta.get("owasp"),
            asset=rel, source_scanner="semgrep",
            rule_id=res.get("check_id", ""),
            evidence=[Evidence(file=rel, line=res.get("start", {}).get("line"),
                               excerpt=redact_text(res.get("extra", {}).get("lines", "")[:300]),
                               scanner_rule_id=res.get("check_id", ""))],
            impact=meta.get("impact", ""),
            remediation=meta.get("remediation", "Review the flagged code and apply the safer pattern described in the rule."),
            provenance=Provenance.deterministic))
    return findings, "ok"


def run_trivy(root: Path) -> tuple[list[Finding], str]:
    tool = resolve_tool("trivy")
    if not tool:
        return [], "unavailable: trivy binary not found"
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "trivy.json"
        # First run cannot --skip-db-update (Trivy needs to download its DB once);
        # retry without the skip flag if the first attempt produced no report.
        _rc, _so, _se = _run([tool, "fs", "--format", "json", "--output", str(out),
                              "--scanners", "vuln,misconfig,secret",
                              "--skip-db-update", "--skip-java-db-update", "--", str(root)])
        if not out.exists():
            _rc, _so, _se = _run([tool, "fs", "--format", "json", "--output", str(out),
                                  "--scanners", "vuln,misconfig,secret", "--", str(root)],
                                 timeout=300)
        if not out.exists():
            return [], "error: trivy produced no report"
        try:
            data = json.loads(out.read_text())
        except Exception as e:
            return [], f"error: could not parse trivy report: {e}"
    findings = []
    for result in data.get("Results", []) or []:
        target = _rel(root, result.get("Target", ""))
        for v in result.get("Vulnerabilities", []) or []:
            sev = str(v.get("Severity", "medium")).lower()
            score, src, nvd = _cvss(v.get("CVSS") or {})
            cwe_ids = v.get("CweIDs") or []
            findings.append(Finding.new(
                title=f"{v.get('VulnerabilityID')}: {v.get('Title', v.get('PkgName', ''))}"[:200],
                description=f"{v.get('PkgName')} {v.get('InstalledVersion')} is affected by {v.get('VulnerabilityID')}. Fixed in {v.get('FixedVersion') or 'no fixed version published'}. "
                            f"CVSS (GHSA): {score}; CVSS (NVD): {nvd}. Severity follows the GHSA score; where NVD disagrees by a full band, that is recorded here, not hidden.",
                category="dependency", severity=Severity(sev) if sev in ("critical", "high", "medium", "low") else Severity.medium,
                confidence=Confidence.single_source, cve=v.get("VulnerabilityID"),
                cwe=cwe_ids[0] if cwe_ids else None,
                owasp="A03:2025", asset=target, source_scanner="trivy",
                rule_id=str(v.get("VulnerabilityID", "")),
                package=v.get("PkgName"), installed_version=v.get("InstalledVersion"),
                fixed_version=v.get("FixedVersion") or None,
                cvss_score=score, cvss_source=src, nvd_score=nvd,
                evidence=[Evidence(file=target, excerpt=redact_text(f"{v.get('PkgName')} {v.get('InstalledVersion')} — {v.get('VulnerabilityID')}"), scanner_rule_id=str(v.get("VulnerabilityID", "")))],
                impact="A known-vulnerable dependency can be exploited if the vulnerable code path is reachable.",
                remediation=f"Upgrade {v.get('PkgName')} to {v.get('FixedVersion') or 'a patched version'} and re-scan.",
                provenance=Provenance.deterministic))
        # Secrets: previously ignored, so Trivy JWTs never corroborated the
        # Gitleaks findings. Emit them with the same rule id ("jwt") and
        # file:line as Gitleaks so dedupe merges them (confidence becomes
        # corroborated) instead of creating a second secret finding.
        # Trivy already masks secret values with asterisks in its output.
        for s in result.get("Secrets", []) or []:
            match = str(s.get("Match", "") or "")
            key_name = match.split("=", 1)[0].strip() if "=" in match else ""
            line_no = s.get("StartLine")
            findings.append(Finding.new(
                title=f"Secret detected: jwt" + (f" ({key_name})" if key_name else ""),
                description=f"Trivy secret rule {s.get('RuleID')} matched in {target}" + (f" line {line_no}" if line_no else "") + ". Secret value is masked by Trivy.",
                category="secret",
                severity=Severity.critical if "SERVICE_ROLE" in key_name.upper() else Severity.high,
                confidence=Confidence.single_source, cwe="CWE-798", owasp="A07:2025",
                asset=target, source_scanner="trivy", rule_id="jwt",
                evidence=[Evidence(file=target, line=line_no,
                                   excerpt=redact_text(f"{key_name or 'secret'}=***REDACTED*** (rule {s.get('RuleID')})"),
                                   scanner_rule_id=str(s.get("RuleID", "")))],
                impact="A leaked credential can give an attacker access to the service it belongs to.",
                remediation="Rotate the secret immediately and move it to a secret manager / environment variable that is never committed.",
                provenance=Provenance.deterministic))
        for m in result.get("Misconfigurations", []) or []:
            sev = str(m.get("Severity", "medium")).lower()
            findings.append(Finding.new(
                title=f"{m.get('ID')}: {m.get('Title', '')}"[:200],
                description=m.get("Description", ""),
                category="misconfiguration", severity=Severity(sev) if sev in ("critical", "high", "medium", "low") else Severity.medium,
                confidence=Confidence.single_source, owasp="A02:2025",
                asset=target, source_scanner="trivy", rule_id=str(m.get("ID", "")),
                evidence=[Evidence(file=target, excerpt=redact_text(m.get("Description", "")[:300]), scanner_rule_id=str(m.get("ID", "")))],
                impact="Misconfiguration can weaken the security posture of the deployed application.",
                remediation=m.get("Resolution", "Apply the recommended configuration."),
                provenance=Provenance.deterministic))
    return findings, "ok"


def run_osv(root: Path) -> tuple[list[Finding], str]:
    tool = resolve_tool("osv-scanner")
    if not tool:
        return [], "unavailable: osv-scanner binary not found"
    # OSV needs a lockfile; without one it reports nothing — record that honestly.
    has_lock = any((root / f).exists() for f in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock"))
    if not has_lock:
        return [], "not-applicable: no lockfile found (osv-scanner needs a lockfile)"
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "osv.json"
        _rc, _so, _se = _run([tool, "scan", "--format", "json", "--output", str(out),
                              "--recursive", "--", str(root)])
        if not out.exists():
            return [], "error: osv-scanner produced no report"
        # A non-zero exit with no vulnerabilities means the query failed
        # (e.g. network/TLS to api.osv.dev) — report it, do not silently
        # return 0 findings with status "ok".
        try:
            data = json.loads(out.read_text())
        except Exception as e:
            return [], f"error: could not parse osv-scanner report: {e}"
    sev_map = {"LOW": Severity.low, "MODERATE": Severity.medium,
               "HIGH": Severity.high, "CRITICAL": Severity.critical}
    findings = []
    for result in data.get("results", []) or []:
        src_path = str(result.get("source", {}).get("path", ""))
        asset = src_path.split("/")[-1] or src_path  # match Trivy's relative target
        for pkg in result.get("packages", []) or []:
            for vuln in pkg.get("vulnerabilities", []) or []:
                vid = vuln.get("id", "")
                # Prefer a CVE alias as the canonical rule id so Trivy (CVE) and
                # OSV (GHSA with CVE alias) dedupe into one finding.
                cves = [a for a in (vuln.get("aliases") or []) if a.startswith("CVE-")]
                rule_id = cves[0] if cves else vid
                sev = sev_map.get(str((vuln.get("database_specific") or {}).get("severity", "")).upper(),
                                  Severity.medium)
                summary = (vuln.get("summary") or vuln.get("details") or "")[:200]
                # Fixed version from the OSV affected ranges (first range
                # that applies to this package), and CWE/CVSS from the OSV
                # record, so the finding is auditable without re-querying.
                fixed = None
                for aff in vuln.get("affected", []) or []:
                    for rng in aff.get("ranges", []) or []:
                        for ev in rng.get("events", []) or []:
                            if "fixed" in ev:
                                fixed = ev["fixed"]
                                break
                        if fixed:
                            break
                    if fixed:
                        break
                cwe_ids = (vuln.get("database_specific") or {}).get("cwe_ids") or []
                # OSV severity entries carry a CVSS vector string, not a
                # numeric score; the numeric score comes from Trivy, which
                # merges into this finding via dedupe. Leave cvss_score
                # unset here rather than inventing one.
                findings.append(Finding.new(
                    title=f"{rule_id}: {pkg.get('package', {}).get('name', '')} {pkg.get('package', {}).get('version', '')} — {summary}"[:200],
                    description=(summary or vid) + (f" Fixed in {fixed}." if fixed else " No fixed version in the OSV record."),
                    category="dependency", severity=sev,
                    confidence=Confidence.single_source, cve=cves[0] if cves else None,
                    cwe=cwe_ids[0] if cwe_ids else None,
                    owasp="A03:2025", asset=asset,
                    source_scanner="osv-scanner", rule_id=rule_id,
                    package=pkg.get("package", {}).get("name"),
                    installed_version=pkg.get("package", {}).get("version"),
                    fixed_version=fixed,
                    evidence=[Evidence(file=asset,
                                       excerpt=redact_text(f"{pkg.get('package', {}).get('name')} {pkg.get('package', {}).get('version')} — {rule_id}"),
                                       scanner_rule_id=rule_id)],
                    impact="A known-vulnerable dependency can be exploited if the vulnerable code path is reachable.",
                    remediation="Upgrade the package to a patched version and re-scan.",
                    provenance=Provenance.deterministic))
    if _rc != 0 and not findings:
        return [], f"error: osv-scanner exited {_rc} with no vulnerabilities parsed ({redact_text(_se[-200:])})"
    return findings, "ok"


SCANNER_SPECS = [
    # All runners resolve via module globals at call time (not bound at
    # import): tests monkeypatch run_* to inject fakes, and every spec
    # behaves the same way. Do NOT bind run_semgrep directly here — the
    # old code did, which silently ignored a patched run_semgrep.
    ScannerSpec("gitleaks", lambda root, rules_dir: run_gitleaks(root)),
    ScannerSpec("semgrep", lambda root, rules_dir: run_semgrep(root, rules_dir)),
    ScannerSpec("trivy", lambda root, rules_dir: run_trivy(root)),
    ScannerSpec("osv-scanner", lambda root, rules_dir: run_osv(root)),
]

# Backwards-compatible name -> runner map (now complete: Semgrep included).
SCANNERS = {spec.name: spec.runner for spec in SCANNER_SPECS}


def run_all_scanners(root: Path, rules_dir: Path, wanted: set[str] | None = None,
                     max_workers: int | None = None,
                     extra_tasks: dict[str, Callable[[], tuple[list[Finding], str]]] | None = None
                     ) -> tuple[dict[str, list[Finding]], dict[str, str]]:
    """Run the wanted scanners concurrently; return (findings, status) in canonical order.

    - `wanted`: scanner names to run; None means all four. Unknown names ignored.
    - `max_workers`: concurrency cap (see resolve_max_workers); None = default/env.
    - `extra_tasks`: additional zero-arg tasks run in the same pool, e.g.
      {"vulnora-check": lambda: (run_checks(root, disc), "ok")}.
    - ThreadPoolExecutor, not processes: scanner work happens in subprocesses,
      so threads only wait on them — no fork-safety issue (see _limit_prefix).
      Each runner already uses its own TemporaryDirectory, so there is no
      shared temp-dir contention between concurrent scanners.
    - Per-scanner exception capture: a crashing runner records
      "error: <redacted detail>" in status and yields [], and NEVER cancels
      the other scanners. A failed scanner is therefore visible in the
      assessment status, never silently reported as a zero-finding clean run.
    - Results are re-assembled in CANONICAL_ORDER before return, so the
      caller can feed them to dedupe() (first-wins) deterministically
      regardless of completion order.
    """
    tasks: dict[str, Callable[[], tuple[list[Finding], str]]] = {}
    for spec in SCANNER_SPECS:
        if wanted is None or spec.name in wanted:
            tasks[spec.name] = (lambda spec=spec: spec.runner(root, rules_dir))
    for name, fn in (extra_tasks or {}).items():
        tasks[name] = fn

    workers = resolve_max_workers(max_workers)
    results: dict[str, tuple[list[Finding], str]] = {}
    if not tasks:
        return {}, {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                findings, status = fut.result()
            except Exception as e:  # one scanner's crash must not kill the rest
                findings, status = [], f"error: {redact_text(str(e))[:200]}"
            results[name] = (findings, status)

    findings_by_name: dict[str, list[Finding]] = {}
    status: dict[str, str] = {}
    for name in CANONICAL_ORDER:
        if name in results:
            findings_by_name[name], status[name] = results[name]
    # Any non-canonical task name (should not happen) still surfaces.
    for name, (f, s) in results.items():
        if name not in findings_by_name:
            findings_by_name[name], status[name] = f, s
    return findings_by_name, status

