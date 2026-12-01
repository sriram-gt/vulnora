"""Structured remediation intelligence — Phase 6 (Stages 2-5).

One structured ``Remediation`` per canonical finding, built ONLY from
evidence already on the finding plus files read from the scanned tree
at scan time (lockfile, manifest, the flagged file itself). No AI, no
cloud calls, no invented versions, no fabricated file contents.

Design decisions (Stage 2/5 — recorded here because they constrain
the whole module):

* Cache: remediation is computed AFTER the L1 dedupe + L2 canonical
  merge, in ``__main__.cmd_scan``, on the final findings. Cache
  entries store per-scanner L1 findings and NEVER contain
  ``remediation_detail``. Adding the optional field therefore needs NO
  cache format bump (``CACHE_FORMAT_VERSION`` stays 2): old v2 entries
  without the field validate with the default (None). See
  ``tests/test_remediation.py::test_old_cache_entry_without_remediation_validates``.
* Determinism: for the same finding + the same offline evidence
  (lockfile, manifest, file contents) the engine produces the same
  remediation, so a warm scan and a ``--no-cache`` scan agree. The
  only per-run values are timestamps (``verified_at``,
  ``registry_checked_at``), which the equality test normalises. The
  registry existence check NEVER changes the verification state (see
  below), so warm/cold cannot diverge on it either.
* Registry: the npm registry check is best-effort only. It answers
  one question — "does this version exist in the registry" — and that
  answer is recorded in provenance only. It does NOT prove the version
  contains the fix and does NOT prove compatibility; those three
  claims are kept separate in the model and in the explanation text.
  The check is skipped (recorded, not an error) when disabled, when
  the registry is unreachable (one failed attempt latches the whole
  scan offline), or when there is no recommended version to check.
  Lookups carry package name + version only — never source code, raw
  secrets, identity keys, or unredacted evidence — and only the HTTP
  status + a shape-checked ``version`` field are ever read; the
  response body is never stored.
* No fixed version is ever invented. A version is recommended only
  when it appears in authoritative vulnerability data present in the
  scan (the finding's fixed versions, corroborated across sources)
  and is newer than the installed version. If in doubt, the engine
  says so in ``limitations`` and downgrades the verification state.
* Snippets: a suggested patch is included ONLY when it is (a) a
  canonical, rule-specific pattern that does not depend on the
  project's file contents, or (b) built from file content actually
  read from the scanned tree at scan time. Every snippet is labelled
  as an untested suggestion requiring human review. If the context
  needed for a snippet is missing, the snippet is omitted and the
  reason is recorded in ``limitations``.
* Verification states: ``verified`` is available ONLY for dependency
  findings (an authoritative fixed version + cross-source agreement
  + lockfile-confirmed installed version + a constraint-compatible
  upgrade). Config/application findings can reach at most
  ``partially_verified`` (rule + file + line confirmed from project
  evidence); a templated suggestion is never promoted to verified.
"""
from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from pydantic import BaseModel, Field, model_validator

if TYPE_CHECKING:  # runtime import would be a normalize <-> remediation cycle
    from .normalize import Finding

__all__ = [
    "RemediationVerification",
    "RemediationProvenance",
    "Remediation",
    "RemediationEngine",
    "RegistryChecker",
    "NpmEcosystem",
    "ECOSYSTEMS",
    "normalize_fixed_versions",
    "satisfies_range",
    "compare_versions",
    "UNTESTED_SNIPPET_NOTE",
]

UNTESTED_SNIPPET_NOTE = (
    "Untested suggestion — it was not executed or tested against this "
    "project. Review it carefully and apply it only after human review."
)

# Advisory ids are validated before any URL is built from them, so a
# crafted id can never inject a malicious URL into provenance.
_ADVISORY_RE = re.compile(r"^(?:CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$")


def advisory_url(advisory_id: str) -> str | None:
    """Canonical advisory URL for a validated CVE/GHSA id, else None.

    The URL shape is allowlisted in privacy._is_safe_provenance_url so
    it survives redact_finding_dict on save; an unvalidated id yields
    no URL at all rather than a guessed one."""
    if not isinstance(advisory_id, str) or not _ADVISORY_RE.match(advisory_id):
        return None
    return f"https://osv.dev/vulnerability/{advisory_id}"


class RemediationVerification(str, Enum):
    verified = "verified"  # dependency only: authoritative fix + cross-source
    # agreement + lockfile-confirmed installed version + compatible upgrade
    partially_verified = "partially_verified"  # recommended but some
    # verification condition is missing (sources disagree, lockfile
    # unavailable, major upgrade, rule+file+line confirmed for config)
    unverified = "unverified"  # suggested but applicability unconfirmed
    no_known_fix = "no_known_fix"  # no fixed version in any authoritative source
    not_applicable = "not_applicable"  # the finding needs no fix


class RemediationProvenance(BaseModel):
    """One source consulted for a remediation. External responses are
    untrusted data: only the fields below are ever stored — never a raw
    external payload. ``version_info`` is the version information the
    source returned (e.g. the fixed version(s) it reported)."""
    source: str  # e.g. "trivy", "osv-scanner", "npm-registry", "vulnora-check"
    advisory_id: Optional[str] = None  # CVE/GHSA/rule id where available
    url: Optional[str] = None  # advisory/registry URL, allowlisted shape only
    reference: Optional[str] = None  # human-readable reference, e.g. "Trivy advisory CVE-…"
    verified_at: str  # UTC ISO timestamp of the check
    version_info: Optional[str] = None
    # Registry existence check (best-effort, informational only — never
    # changes the verification state). registry_exists None = unknown
    # (not checked, unreachable, or the response failed shape validation).
    registry_checked: bool = False
    registry_exists: Optional[bool] = None
    registry_checked_at: Optional[str] = None


class Remediation(BaseModel):
    """Structured remediation for one finding. ``id`` is distinct from
    the finding id (``rem-<finding id>``) and deliberately short: the
    save-time redaction masks >=32-char high-entropy tokens, so a
    longer id with a slug suffix would be destroyed on save."""
    id: str
    type: str  # dependency-upgrade | config-change | secret-rotation |
    # code-change | generic
    title: str
    explanation: str  # why this change addresses the underlying issue
    applicability: str  # why it applies to THIS project (exact package /
    # version / file:line from the finding's evidence)
    verification: RemediationVerification
    affected_package: Optional[str] = None
    affected_file: Optional[str] = None
    affected_line: Optional[int] = None
    installed_version: Optional[str] = None
    recommended_fixed_version: Optional[str] = None
    alternative_fixed_versions: list[str] = Field(default_factory=list)
    version_constraints: Optional[str] = None  # declared constraint, e.g.
    # "package.json dependencies: next: 14.0.0 (exact pin)"
    constraint_status: Optional[str] = None  # satisfies | same-major |
    # major-upgrade | unknown | absent
    suggested_patch: Optional[str] = None  # untested snippet, or None
    suggested_patch_note: Optional[str] = None  # the untested label, when
    # a patch is present
    provenance: list[RemediationProvenance] = Field(default_factory=list)
    verified_at: str  # UTC ISO timestamp
    limitations: list[str] = Field(default_factory=list)  # unresolved
    # assumptions, downgrades, and why a snippet/fix is missing
    sources: list[str] = Field(default_factory=list)  # contributing
    # scanners/rules that support this remediation

    @model_validator(mode="after")
    def _label_snippet(self):
        if self.suggested_patch is not None and self.suggested_patch_note is None:
            self.suggested_patch_note = UNTESTED_SNIPPET_NOTE
        return self


# --- Versions: parsing, comparison, npm ranges ---------------------------
# A small, self-contained semver implementation (no third-party dep):
# the engine must compare versions and evaluate the project's declared
# npm constraints without guessing.

_VERSION_RE = re.compile(
    r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$")


def parse_version(value: str) -> tuple | None:
    """Parse a version string into (major, minor, patch, prerelease)
    where prerelease is a tuple of identifiers or None. Missing minor /
    patch default to 0. Returns None when the string is not a version."""
    if not isinstance(value, str):
        return None
    m = _VERSION_RE.match(value.strip())
    if not m:
        return None
    major, minor, patch, pre, _build = m.groups()
    prerelease = tuple(pre.split(".")) if pre else None
    return (int(major), int(minor or 0), int(patch or 0), prerelease)


def _compare_prerelease(a: tuple | None, b: tuple | None) -> int:
    """Semver prerelease precedence: no prerelease > any prerelease;
    numeric identifiers compare numerically, alphanumeric lexically,
    numeric < alphanumeric; a shorter prefix is smaller."""
    if a is None and b is None:
        return 0
    if a is None:
        return 1
    if b is None:
        return -1
    for x, y in zip(a, b):
        if x == y:
            continue
        x_num, y_num = x.isdigit(), y.isdigit()
        if x_num and y_num:
            return -1 if int(x) < int(y) else 1
        if x_num:
            return -1
        if y_num:
            return 1
        return -1 if x < y else 1
    if len(a) == len(b):
        return 0
    return -1 if len(a) < len(b) else 1


def compare_versions(a: str, b: str) -> int | None:
    """-1/0/1 by semver precedence, or None when either side is not a
    version. Build metadata is ignored (semver §11)."""
    pa, pb = parse_version(a), parse_version(b)
    if pa is None or pb is None:
        return None
    if pa[:3] != pb[:3]:
        return -1 if pa[:3] < pb[:3] else 1
    return _compare_prerelease(pa[3], pb[3])


def is_stable_version(value: str) -> bool:
    """True when the version parses and has no prerelease tag. A canary
    / beta / rc build is never recommended as the fixed version when a
    stable candidate exists."""
    parsed = parse_version(value)
    return parsed is not None and parsed[3] is None


# npm range evaluation: comparators are (op, version-tuple) bounds.
# Supported forms: ^, ~, >=, >, <=, <, =, exact, partial (1.2, 1),
# wildcards (1.2.x, 1.x, *, x), hyphen ranges (1.2.3 - 2.3.4), and ||
# unions. Anything else -> the range is unparseable (None), never guessed.
_RANGE_ATOM = re.compile(
    r"^(>=|<=|>|<|=|\^|~)?\s*(v?\d+(?:\.(?:\d+|x|\*))?(?:\.(?:\d+|x|\*))?(?:-[0-9A-Za-z.-]+)?)$",
    re.IGNORECASE)
_HYPHEN = re.compile(r"^\s*(\S+)\s+-\s+(\S+)\s*$")


def _bounds_for_atom(op: str, version: str) -> list[tuple[str, tuple]] | None:
    """Convert one range atom to [lower, upper) style bounds, or None
    when the atom is unparseable. Bounds are (op, parsed-version)
    pairs; '>=' / '<' / '>' / '<=' / '=' are evaluated directly."""
    raw = version.strip()
    core = raw.split("-")[0]
    pre = "-" + raw.split("-", 1)[1] if "-" in raw else ""
    parts = core.split(".")
    has_x = any(p.lower() in ("x", "*") for p in parts)
    nums = [int(p) if p.isdigit() else None for p in parts]
    while len(nums) < 3:
        nums.append(None)
    major, minor, patch = nums[0], nums[1], nums[2]

    def ver(ma: int, mi: int, pa: int, prerelease: str = "") -> tuple:
        return (ma, mi, pa, tuple(prerelease[1:].split(".")) if prerelease else None)

    if op in ("", "=") and not has_x:
        # Exact (partial versions are wildcards: "1.2" means 1.2.x).
        if minor is None:
            return [(">=", ver(major, 0, 0)), ("<", ver(major + 1, 0, 0))]
        if patch is None:
            return [(">=", ver(major, minor, 0)), ("<", ver(major, minor + 1, 0))]
        return [(">=", ver(major, minor, patch, pre)), ("<", ver(major, minor, patch + 1))]
    if op in ("", "=") and has_x:
        if major is None:
            return []  # "*" — no bounds
        if minor is None:
            return [(">=", ver(major, 0, 0)), ("<", ver(major + 1, 0, 0))]
        return [(">=", ver(major, minor, 0)), ("<", ver(major, minor + 1, 0))]
    if op == "^":
        if minor is None:
            return [(">=", ver(major, 0, 0)), ("<", ver(major + 1, 0, 0))]
        if patch is None:
            if major == 0:
                return [(">=", ver(0, minor, 0)), ("<", ver(0, minor + 1, 0))]
            return [(">=", ver(major, minor, 0)), ("<", ver(major + 1, 0, 0))]
        base = ver(major, minor, patch, pre)
        if major > 0:
            return [(">=", base), ("<", ver(major + 1, 0, 0))]
        if minor > 0:
            return [(">=", base), ("<", ver(0, minor + 1, 0))]
        return [(">=", base), ("<", ver(0, 0, patch + 1))]
    if op == "~":
        if minor is None:
            return [(">=", ver(major, 0, 0)), ("<", ver(major + 1, 0, 0))]
        if patch is None:
            return [(">=", ver(major, minor, 0)), ("<", ver(major, minor + 1, 0))]
        return [(">=", ver(major, minor, patch, pre)),
                ("<", ver(major, minor + 1, 0))]
    if op in (">=", ">", "<=", "<"):
        if has_x or minor is None or patch is None:
            return None  # wildcards with a comparison op are not evaluated
        target = ver(major, minor, patch, pre)
        if op == ">=":
            return [(">=", target)]
        if op == ">":
            return [(">", target)]
        if op == "<=":
            # "<= 1.2.3" includes 1.2.3 and its prereleases are handled by
            # the bound comparison; "< 1.2.4" is the exact equivalent.
            return [("<", ver(major, minor, patch + 1))]
        return [("<", target)]
    return None


def _parse_range(range_str: str) -> list[list[tuple[str, tuple]]] | None:
    """Parse an npm range into a list of comparator sets (|| union).
    None when any part is unparseable."""
    if not isinstance(range_str, str) or not range_str.strip():
        return None
    text = range_str.strip()
    if text in ("*", "x", "X", "latest"):
        return [[]]
    out: list[list[tuple[str, tuple]]] = []
    for alternative in text.split("||"):
        alternative = alternative.strip()
        if not alternative:
            return None
        bounds: list[tuple[str, tuple]] = []
        m = _HYPHEN.match(alternative)
        if m:
            lo, hi = m.group(1), m.group(2)
            lo_bounds = _bounds_for_atom("", lo)
            if lo_bounds is None:
                return None
            # The lower end contributes only its >= bound: the exact
            # conversion's "< next" bound would wrongly cap the range
            # (e.g. "14.0.0 - 14.5.0" must admit 14.2.25).
            bounds.extend([b for b in lo_bounds if b[0] == ">="])
            # Hyphen upper end: partial means "up to the next" (>=1.2
            # <2.4.0 for "1.2 - 2.3"); a full version is inclusive.
            hi_core = hi.split("-")[0]
            hi_parts = hi_core.split(".")
            if len(hi_parts) < 3 or any(p.lower() in ("x", "*") for p in hi_parts):
                hi_bounds = _bounds_for_atom("", hi)
                if hi_bounds is None:
                    return None
                bounds.extend([b for b in hi_bounds if b[0] == "<"])
            else:
                parsed_hi = parse_version(hi)
                if parsed_hi is None:
                    return None
                bounds.append(("<", (parsed_hi[0], parsed_hi[1], parsed_hi[2] + 1, None)))
            out.append(bounds)
            continue
        for atom in alternative.split():
            m = _RANGE_ATOM.match(atom)
            if not m:
                return None
            atom_bounds = _bounds_for_atom(m.group(1) or "", m.group(2))
            if atom_bounds is None:
                return None
            bounds.extend(atom_bounds)
        out.append(bounds)
    return out


def _bound_holds(bound: tuple[str, tuple], version: tuple) -> bool:
    op, target = bound
    cmp = _compare_parsed(version, target)
    if op == ">=":
        return cmp >= 0
    if op == ">":
        return cmp > 0
    if op == "<":
        return cmp < 0
    if op == "<=":
        return cmp <= 0
    return cmp == 0  # "="


def _compare_parsed(a: tuple, b: tuple) -> int:
    if a[:3] != b[:3]:
        return -1 if a[:3] < b[:3] else 1
    return _compare_prerelease(a[3], b[3])


def satisfies_range(version: str, range_str: str) -> bool | None:
    """Does `version` satisfy the npm `range_str`? None when the version
    or the range cannot be parsed (unknown, never guessed). A prerelease
    version satisfies only a range that itself mentions a prerelease
    (npm's rule, simplified: the range text contains '-')."""
    parsed = parse_version(version)
    if parsed is None:
        return None
    if parsed[3] is not None and "-" not in (range_str or ""):
        return False
    sets = _parse_range(range_str)
    if sets is None:
        return None
    for bounds in sets:
        if all(_bound_holds(b, parsed) for b in bounds):
            return True
    return False


# --- Fixed-version normalisation -------------------------------------------
# DATA-QUALITY QUIRK (live assessment 815c6d0ee1f0): `fixed_versions` can
# hold a comma-joined string as one list element, e.g.
# ['13.5.9', '13.5.9, 14.2.25, 15.2.3, 12.3.5'] — Trivy's FixedVersion
# lists every fixed release branch, comma-joined, while OSV records one
# fixed version per range. The engine splits and validates every entry
# and never trusts a raw value.
def normalize_fixed_versions(values) -> tuple[list[str], list[str]]:
    """Split comma-joined entries, strip, dedupe (sorted), validate.
    Returns (valid_versions, rejected_values). A rejected value is
    recorded in limitations by the caller, never silently used."""
    valid: set[str] = set()
    rejected: list[str] = []
    items = values if isinstance(values, (list, tuple, set)) else ([values] if values else [])
    for item in items:
        if not isinstance(item, str):
            rejected.append(str(item))
            continue
        for part in item.split(","):
            part = part.strip()
            if not part:
                continue
            if parse_version(part) is None:
                rejected.append(part)
            else:
                valid.add(part)
    return sorted(valid), sorted(set(rejected))


# --- Ecosystems --------------------------------------------------------------
# A registry so other ecosystems (pip, maven, …) can be added later. Only
# npm is implemented: the fixtures are npm, and an unimplemented
# ecosystem must say so (limitation + downgraded verification), never
# guess npm semantics for another lockfile format.
class Ecosystem:
    """Per-ecosystem knowledge: where the lockfile/manifest live, how to
    read the installed version and the declared constraint, where to
    check existence, and how to phrase the upgrade command."""
    name: str = ""
    lockfile_names: tuple[str, ...] = ()
    manifest_names: tuple[str, ...] = ()

    def installed_version(self, project_dir: Path, package: str
                          ) -> tuple[str | None, str | None]:
        """(version, lockfile_version_seen) — version is None when the
        package is not in the lockfile; lockfile_version_seen is the
        version recorded there when it differs (mismatch evidence)."""
        raise NotImplementedError

    def lockfile_exists(self, project_dir: Path) -> bool:
        return any((project_dir / name).is_file() for name in self.lockfile_names)

    def declared_constraint(self, project_dir: Path, package: str
                            ) -> tuple[str | None, str | None]:
        """(constraint, section) — constraint is None when the package
        is not declared in the manifest."""
        raise NotImplementedError

    def registry_url(self, package: str, version: str) -> str:
        raise NotImplementedError

    def upgrade_command(self, package: str, version: str) -> str:
        raise NotImplementedError


class NpmEcosystem(Ecosystem):
    name = "npm"
    lockfile_names = ("package-lock.json",)
    manifest_names = ("package.json",)

    def installed_version(self, project_dir: Path, package: str
                          ) -> tuple[str | None, str | None]:
        try:
            data = json.loads((project_dir / "package-lock.json").read_text())
        except Exception:
            return None, None
        if not isinstance(data, dict):
            return None, None
        # lockfileVersion 3: packages["node_modules/<pkg>"]["version"]
        packages = data.get("packages") or {}
        entry = packages.get(f"node_modules/{package}") if isinstance(packages, dict) else None
        if isinstance(entry, dict) and entry.get("version"):
            return str(entry["version"]), None
        # lockfileVersion 1/2 fallback: dependencies[<pkg>]["version"]
        deps = data.get("dependencies") or {}
        entry = deps.get(package) if isinstance(deps, dict) else None
        if isinstance(entry, dict) and entry.get("version"):
            return str(entry["version"]), None
        return None, None

    def declared_constraint(self, project_dir: Path, package: str
                            ) -> tuple[str | None, str | None]:
        try:
            data = json.loads((project_dir / "package.json").read_text())
        except Exception:
            return None, None
        if not isinstance(data, dict):
            return None, None
        for section in ("dependencies", "devDependencies"):
            declared = data.get(section) or {}
            if isinstance(declared, dict) and package in declared:
                return str(declared[package]), section
        return None, None

    def registry_url(self, package: str, version: str) -> str:
        # Scoped names need the slash encoded: @scope%2fpkg.
        quoted = urllib.parse.quote(package, safe="@")
        return (f"https://registry.npmjs.org/{quoted}/"
                f"{urllib.parse.quote(version, safe='')}")

    def upgrade_command(self, package: str, version: str) -> str:
        return f"npm install {package}@{version}"


ECOSYSTEMS: dict[str, Ecosystem] = {"npm": NpmEcosystem()}


def detect_ecosystem(project_dir: Path) -> Ecosystem | None:
    """npm when a package-lock.json or package.json is present in the
    project dir; None otherwise (the engine then records the ecosystem
    as unknown instead of guessing)."""
    if (project_dir / "package-lock.json").is_file() or \
            (project_dir / "package.json").is_file():
        return ECOSYSTEMS["npm"]
    return None


# --- Registry existence check (best-effort, informational only) ------------
class RegistryChecker:
    """Existence check against a package registry. Answers ONLY whether
    a version exists there — never whether it contains the fix, never
    whether it is compatible. Results are cached in-memory per scan
    (never persisted beyond the provenance record) and NEVER change the
    verification state, so warm/cold scans cannot diverge on them.

    Transport failure latches the whole scan offline: one failed
    attempt means every later lookup returns None immediately instead
    of paying a timeout per version. A 404 is an ANSWER (the version
    does not exist), not a failure. Any other HTTP status, a malformed
    body, or a version mismatch is "unknown", not an error."""

    def __init__(self, timeout_s: float = 3.0, max_workers: int = 4):
        self.timeout_s = timeout_s
        self.max_workers = max_workers
        self._cache: dict[tuple[str, str, str], bool | None] = {}
        self._unreachable = False
        self._lock = threading.Lock()

    def exists(self, ecosystem: Ecosystem, package: str, version: str
               ) -> tuple[bool | None, bool]:
        """(exists, checked): exists True/False when the registry
        answered, None when unknown; checked False when the lookup was
        skipped (latched offline or cached as unknown)."""
        key = (ecosystem.name, package, version)
        with self._lock:
            if key in self._cache:
                return self._cache[key], self._cache[key] is not None
            if self._unreachable:
                return None, False
        result = self._lookup(ecosystem.registry_url(package, version), version)
        with self._lock:
            if result == "unreachable":
                self._unreachable = True
                self._cache[key] = None
                return None, False
            self._cache[key] = result
            return result, True

    def check_many(self, items: list[tuple[Ecosystem, str, str]]
                   ) -> dict[tuple[str, str, str], tuple[bool | None, bool]]:
        """Check several (ecosystem, package, version) triples
        concurrently (bounded pool). Returns {(ecosystem, package,
        version): (exists, checked)}."""
        if not items:
            return {}
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            results = list(pool.map(
                lambda it: self.exists(it[0], it[1], it[2]), items))
        return {(eco.name, pkg, ver): res
                for (eco, pkg, ver), res in zip(items, results)}

    def _lookup(self, url: str, version: str) -> bool | None | str:
        """One registry lookup. Returns True (exists), False (404),
        None (unknown — other HTTP status or malformed body), or the
        string "unreachable" (transport failure — latches the scan).
        Only the status code and a shape-checked `version` field are
        read; the body is never stored."""
        req = urllib.request.Request(
            url, headers={
                "Accept": "application/json",
                "User-Agent": "Vulnora/phase6-remediation (best-effort existence check)",
            })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                if resp.status != 200:
                    return None
                raw = resp.read(65536)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return False
            return None
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return "unreachable"
        try:
            body = json.loads(raw)
        except Exception:
            return None  # malformed response: unknown, never trusted
        if not isinstance(body, dict):
            return None
        # The registry manifest for <pkg>/<version> carries "version":
        # it must match the version asked for, or the response is not
        # evidence about that version.
        return True if str(body.get("version")) == version else None


# --- Engine ------------------------------------------------------------------
import functools
import os

_VERIFICATION_LEVEL = {"verified": 3, "partially_verified": 2, "unverified": 1}


def _cap(verification: RemediationVerification,
         ceiling: RemediationVerification) -> RemediationVerification:
    """Downgrade `verification` to at most `ceiling` (verified >
    partially_verified > unverified)."""
    if _VERIFICATION_LEVEL[verification.value] > _VERIFICATION_LEVEL[ceiling.value]:
        return ceiling
    return verification


def _version_key(value: str):
    """Sort key via semver comparison (lexical sort is wrong: "10.0" <
    "9.1" lexically)."""
    return functools.cmp_to_key(compare_versions)(value)


def _semver_sorted(values) -> list[str]:
    return sorted(values, key=_version_key)


def _finding_project_dir(root: Path, finding: "Finding") -> Path:
    """The directory holding the finding's lockfile/manifest: the
    asset's directory when the asset IS a lockfile/manifest, else the
    project root. (Dependency assets are lockfile paths, e.g.
    "package-lock.json" or "apps/web/package-lock.json".)"""
    asset = (finding.asset or "").replace("\\", "/")
    base = asset.rsplit("/", 1)[-1]
    if base in ("package-lock.json", "package.json", "pnpm-lock.yaml", "yarn.lock"):
        parent = asset.rsplit("/", 1)[0] if "/" in asset else ""
        return Path(root) / parent if parent else Path(root)
    return Path(root)


def _read_tree_file(root: Path, rel: str, limit: int = 65536) -> str:
    """Read a file from the scanned tree, confined to the project root.
    "" on any failure — the caller treats a missing file as missing
    evidence, never as an error."""
    try:
        base = Path(root).resolve()
        target = (base / rel).resolve()
        if not target.is_relative_to(base):
            return ""
        return target.read_text(errors="ignore")[:limit]
    except Exception:
        return ""


def _primary_evidence(finding: "Finding") -> tuple[str | None, int | None]:
    """(file, line) for the remediation: the finding's asset with the
    first evidence line recorded for it, else the first evidence line
    at all. Never invented — None when the finding carries no line."""
    asset = finding.asset or None
    for e in finding.evidence or []:
        if asset and e.file == asset and e.line is not None:
            return e.file, e.line
    for e in finding.evidence or []:
        if e.line is not None:
            return e.file or asset, e.line
    for e in finding.evidence or []:
        if e.file:
            return e.file, None
    return asset, None


def _is_service_role(finding: "Finding") -> bool:
    """Mirror of normalize._is_service_role, plus the canonical-key
    signal: a canonical service-role finding's key starts with
    "service-role:". Identity is the credential token / key name, never
    the raw value."""
    if (finding.canonical_key or "").startswith("service-role:"):
        return True
    if (finding.canonical_rule or "") == "vulnora-supabase-service-role-in-code":
        return True
    if finding.source_scanner == "semgrep" and "service-role" in (finding.rule_id or "").lower():
        return True
    return "SERVICE_ROLE" in (finding.key_name or "").upper()


_RLS_TABLE_PATTERNS = (
    re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(\w+)\.)?(\w+)", re.I),
    re.compile(r"create\s+policy\b.*?on\s+(?:(\w+)\.)?(\w+)", re.I | re.S),
    re.compile(r"table\s+'(\w+)'", re.I),
    re.compile(r"\bon\s+(?:(\w+)\.)?(\w+)", re.I),
)


def _table_from_finding(finding: "Finding") -> tuple[str | None, str] | None:
    """(schema, table) for an RLS finding, from its title then its
    evidence excerpts (same sources normalize._rls_table uses). None
    when the table cannot be determined — the caller then omits the
    snippet instead of guessing."""
    texts = [finding.title] + [e.excerpt for e in finding.evidence or []]
    fallback: tuple[str | None, str] | None = None
    for text in texts:
        for pattern in _RLS_TABLE_PATTERNS:
            m = pattern.search(text or "")
            if not m:
                continue
            groups = m.groups()
            if len(groups) == 1:
                if fallback is None:
                    fallback = (None, groups[0])
                continue
            if not groups[1]:
                continue
            if groups[0]:
                # Schema-qualified (e.g. public.notes from the CREATE
                # TABLE line) beats a bare table name from the title.
                return groups[0], groups[1]
            if fallback is None:
                fallback = (None, groups[1])
    return fallback


_POLICY_RE = re.compile(
    r"create\s+policy\s+\"?([\w ]+?)\"?\s+on\s+(?:(\w+)\.)?(\w+)\s+for\s+(\w+)\b([^;]*)",
    re.I | re.S)


def _policy_from_finding(finding: "Finding"
                         ) -> tuple[str, str | None, str, str, str] | None:
    """(name, schema, table, operation, statement) for a CREATE POLICY
    finding, from its evidence excerpts. The statement is the verbatim
    evidence text — never reconstructed. None when it cannot be parsed."""
    for e in finding.evidence or []:
        excerpt = e.excerpt or ""
        m = _POLICY_RE.search(excerpt)
        if m:
            name, schema, table, op, _rest = m.groups()
            statement = m.group(0).strip()
            # The regex stops before the terminator; keep it so the
            # quoted "current" statement is verbatim evidence.
            if excerpt[m.end():m.end() + 1] == ";":
                statement += ";"
            return name.strip(), schema, table, op.lower(), statement
    return None


def _supabase_client_binding(text: str) -> str | None:
    """The imported Supabase client binding (e.g. "supabaseServer") from
    file content actually read at scan time. None when the file has no
    such import — the caller omits the snippet instead of guessing a
    variable name."""
    m = re.search(
        r"import\s*\{\s*([A-Za-z_$][\w$]*)\s*\}\s*from\s*[\"'][^\"']*supabase[^\"']*[\"']",
        text or "")
    return m.group(1) if m else None


def _client_from_evidence(finding: "Finding") -> str | None:
    """Fallback: the client binding used in the finding's evidence
    (e.g. `supabaseServer.from(` in a route handler excerpt)."""
    for e in finding.evidence or []:
        m = re.search(r"([A-Za-z_$][\w$]*)\.from\s*\(", e.excerpt or "")
        if m:
            return m.group(1)
    return None


class RemediationEngine:
    """Builds one structured Remediation per finding.

    ``root`` is the scanned project root (lockfile / manifest / flagged
    files are read from it at scan time). ``registry_enabled`` toggles
    the best-effort registry existence check (env
    VULNORA_REGISTRY_CHECK=0 disables it); the check never changes the
    verification state. ``now`` injects the verification timestamp
    (tests); production uses the current UTC time."""

    def __init__(self, root, *, registry_enabled: bool | None = None,
                 registry_timeout_s: float = 3.0, now: str | None = None):
        self.root = Path(root)
        if registry_enabled is None:
            registry_enabled = os.environ.get("VULNORA_REGISTRY_CHECK", "1") != "0"
        self.registry = (RegistryChecker(timeout_s=registry_timeout_s)
                         if registry_enabled else None)
        self._now = now

    @property
    def now(self) -> str:
        return self._now or datetime.now(timezone.utc).isoformat()

    # -- public API ------------------------------------------------------
    def generate(self, finding: "Finding") -> Remediation:
        """Build the remediation for one finding (registry lookup inline)."""
        remediation, item = self._build(finding)
        if item is not None and self.registry is not None:
            eco, package, version = item
            result = self.registry.exists(eco, package, version)
            self._apply_registry(remediation, eco, package, version, result)
        elif item is not None:
            remediation.limitations.append(
                "Registry existence of the recommended version was not "
                "checked (registry check disabled for this scan); "
                "existence is unproven.")
        return remediation

    def generate_all(self, findings: list["Finding"]) -> list[Remediation]:
        """Build remediations for many findings, batching the registry
        lookups through one bounded thread pool instead of paying a
        sequential lookup per finding."""
        built: list[tuple[Remediation, tuple | None]] = [self._build(f) for f in findings]
        items = [item for _, item in built if item is not None]
        results: dict = {}
        if items and self.registry is not None:
            unique = sorted({(eco.name, pkg, ver) for eco, pkg, ver in items})
            lookup = {(eco.name, pkg, ver): (eco, pkg, ver)
                      for eco, pkg, ver in items}
            results = self.registry.check_many([lookup[k] for k in unique])
        out: list[Remediation] = []
        for remediation, item in built:
            if item is not None:
                eco, package, version = item
                if self.registry is not None:
                    self._apply_registry(
                        remediation, eco, package, version,
                        results[(eco.name, package, version)])
                else:
                    remediation.limitations.append(
                        "Registry existence of the recommended version was "
                        "not checked (registry check disabled for this "
                        "scan); existence is unproven.")
            out.append(remediation)
        return out

    def attach(self, finding: "Finding") -> "Finding":
        finding.remediation_detail = self.generate(finding)
        return finding

    def attach_all(self, findings: list["Finding"]) -> list["Finding"]:
        for finding, remediation in zip(findings, self.generate_all(findings)):
            finding.remediation_detail = remediation
        return findings

    # -- routing -----------------------------------------------------------
    def _build(self, finding: "Finding") -> tuple[Remediation, tuple | None]:
        """(remediation, registry_item) — registry_item is
        (ecosystem, package, version) when a registry existence check
        applies, else None."""
        if finding.category == "dependency":
            return self._dependency(finding)
        if _is_service_role(finding):
            return self._service_role(finding), None
        if finding.category == "secret":
            return self._secret(finding), None
        builder = _CONFIG_BUILDERS.get(finding.rule_id or "")
        if builder is not None:
            return builder(self, finding), None
        if finding.source_scanner == "semgrep":
            return self._semgrep_generic(finding), None
        return self._generic(finding), None

    def _apply_registry(self, remediation: Remediation, eco: Ecosystem,
                        package: str, version: str,
                        result: tuple[bool | None, bool]) -> None:
        """Record a registry lookup in provenance (and in limitations
        when the registry says the version does not exist). Never
        changes the verification state."""
        exists, checked = result
        url = eco.registry_url(package, version)
        if checked and exists is True:
            info = f"registry reports version {version} exists"
        elif checked and exists is False:
            info = f"registry reports version {version} does not exist"
            remediation.limitations.append(
                f"The {eco.name} registry reports version {version} of "
                f"{package} does not exist — verify the recommended "
                f"version before upgrading.")
        else:
            info = ("registry lookup did not complete (unreachable, "
                    "disabled, or malformed response) — existence is "
                    "unproven")
        remediation.provenance.append(RemediationProvenance(
            source=f"{eco.name}-registry", url=url,
            reference=f"{eco.name} registry {package}@{version}",
            verified_at=self.now, version_info=info,
            registry_checked=checked, registry_exists=exists,
            registry_checked_at=self.now if checked else None))

    def _base(self, finding: "Finding", *, kind: str, title: str,
              explanation: str, applicability: str,
              verification: RemediationVerification,
              limitations: list[str] | None = None,
              **extra) -> Remediation:
        file, line = _primary_evidence(finding)
        return Remediation(
            id=f"rem-{finding.id}", type=kind, title=title,
            explanation=explanation, applicability=applicability,
            verification=verification,
            affected_file=file, affected_line=line,
            provenance=extra.pop("provenance", []),
            verified_at=self.now,
            limitations=list(limitations or []),
            sources=sorted(set(finding.sources or [finding.source_scanner])),
            **extra)

    # -- dependency remediation (Stage 3) ----------------------------------
    def _dependency(self, finding: "Finding") -> tuple[Remediation, tuple | None]:
        now = self.now
        limitations: list[str] = []
        sources = sorted(set(finding.sources or [finding.source_scanner]))
        # Per-source fixed versions, from merged_from members (each
        # member keeps its own fixed_version) plus the finding itself.
        # The comma-joined quirk is normalised here, per source.
        per_source: dict[str, set[str]] = {}
        rejected: list[str] = []

        def _add(scanner: str, raw: str) -> None:
            if not scanner or not raw:
                return
            valid, bad = normalize_fixed_versions([raw])
            per_source.setdefault(scanner, set()).update(valid)
            rejected.extend(bad)

        for m in finding.merged_from or []:
            if isinstance(m, dict):
                _add(m.get("source_scanner") or "", m.get("fixed_version") or "")
        _add(finding.source_scanner, finding.fixed_version or "")
        all_valid, all_bad = normalize_fixed_versions(finding.fixed_versions or [])
        rejected.extend(all_bad)
        unioned = set(all_valid)
        for vs in per_source.values():
            unioned |= vs
        all_fixed = _semver_sorted(unioned)
        per_source_sorted = {s: _semver_sorted(vs)
                             for s, vs in sorted(per_source.items()) if vs}
        if rejected:
            limitations.append(
                "Ignored unparseable fixed-version value(s) from the "
                f"scanner data: {', '.join(sorted(set(rejected)))}.")

        advisory = finding.cve
        if not advisory and (finding.rule_id or "").startswith(("CVE-", "GHSA-")):
            advisory = finding.rule_id
        advisory = advisory or finding.rule_id or "this vulnerability"
        package = finding.package
        installed = finding.installed_version
        project_dir = _finding_project_dir(self.root, finding)
        ecosystem = detect_ecosystem(project_dir) if package else None

        # Lockfile evidence: the finding's installed version is verified
        # against package-lock.json when the lockfile is present.
        lockfile_status = "not-applicable"
        lockfile_version: str | None = None
        if ecosystem is not None and package:
            if not ecosystem.lockfile_exists(project_dir):
                lockfile_status = "missing"
            else:
                seen, _ = ecosystem.installed_version(project_dir, package)
                if seen is None:
                    lockfile_status = "missing-package"
                elif installed is not None and seen == installed:
                    lockfile_status = "confirmed"
                elif installed is not None:
                    lockfile_status = "mismatch"
                    lockfile_version = seen
                else:
                    # The finding records no installed version; the
                    # lockfile does — use it, labelled as such.
                    installed = seen
                    lockfile_status = "confirmed"
                    limitations.append(
                        "Installed version was not recorded on the "
                        f"finding; {seen} from the lockfile is used instead.")
        if ecosystem is None:
            limitations.append(
                "Ecosystem could not be determined from the scanned tree "
                "(no recognised lockfile or manifest); the installed "
                "version and constraint could not be verified.")

        # Declared constraint from the manifest (never guessed).
        constraint: str | None = None
        constraint_section: str | None = None
        version_constraints: str | None = None
        if ecosystem is not None and package:
            constraint, constraint_section = ecosystem.declared_constraint(
                project_dir, package)
            if constraint:
                version_constraints = (
                    f"package.json {constraint_section}: {package}: {constraint}")
            else:
                version_constraints = (
                    f"package.json: {package} is not declared in "
                    "dependencies or devDependencies")
                limitations.append(
                    "No declared version constraint was found for "
                    f"{package} in package.json; the recommendation "
                    "assumes the constraint can be updated.")

        # Applicable fixed versions: strictly newer than the installed
        # version. A fix for an older release branch (e.g. 13.5.9 when
        # 14.0.0 is installed) is not an applicable upgrade for this
        # install — it fixes a branch this project is not on.
        installed_parsed = parse_version(installed) if installed else None
        applicable = [v for v in all_fixed
                      if installed_parsed is None
                      or (compare_versions(v, installed) or 0) > 0]
        stable = [v for v in applicable if is_stable_version(v)]
        prereleases = [v for v in applicable if not is_stable_version(v)]

        # Cross-source agreement: the per-source fixed-version sets must
        # share at least one version. A source that named no applicable
        # fix is not a disagreement — it simply does not corroborate
        # the recommendation (recorded below).
        nonempty = {s: set(vs) for s, vs in per_source_sorted.items() if vs}
        disagreement = False
        if len(nonempty) >= 2:
            disagreement = not set.intersection(*nonempty.values())
        per_source_applicable = {
            s: [v for v in vs if v in set(stable)]
            for s, vs in per_source_sorted.items()}
        for s, vs in sorted(per_source_applicable.items()):
            if s in nonempty and not vs:
                named = ", ".join(nonempty[s])
                limitations.append(
                    f"{s}'s recorded fixed version(s) ({named}) are older "
                    f"than the installed version ({installed}) and are "
                    "therefore not applicable upgrades for this install; "
                    "the recommendation rests on the other source(s).")

        # Recommendation: the smallest appropriate safe upgrade.
        recommended: str | None = None
        alternatives: list[str] = []
        constraint_status: str | None = None
        if stable:
            if disagreement:
                # Threshold rule: a fixed version is a threshold ("fixed
                # in X" means X and later are fixed). Under disagreement
                # the safe recommendation is the smallest version every
                # source's claim is satisfied by: the max of the
                # per-source minima.
                minima = [_semver_sorted(vs)[0] for vs in
                          per_source_applicable.values() if vs]
                recommended = (_semver_sorted(minima)[-1] if minima
                               else stable[0])
                constraint_status = _constraint_status_for(
                    recommended, constraint, installed_parsed)
                alternatives = [v for v in stable if v != recommended]
                limitations.append(
                    "Sources disagree on the fixed version for "
                    f"{advisory}: " + "; ".join(
                        f"{s} reports {', '.join(vs)}"
                        for s, vs in sorted(per_source_sorted.items()) if vs)
                    + ". The recommendation is the smallest version "
                    "every reporting source's claim is satisfied by; "
                    "the alternatives are listed.")
            else:
                recommended, constraint_status = _select_recommended(
                    stable, constraint, installed_parsed)
                alternatives = [v for v in stable if v != recommended]
            if constraint is None:
                constraint_status = "absent"
            elif _parse_range(constraint) is None:
                constraint_status = "unknown"
        elif all_fixed:
            if prereleases:
                limitations.append(
                    "Only pre-release fixed versions are published for "
                    f"{advisory} ({', '.join(prereleases)}); no stable "
                    "fixed version is recorded in this scan, so none is "
                    "recommended.")
            else:
                limitations.append(
                    "No published fixed version is newer than the "
                    f"installed version ({installed}); the installed "
                    "version may already be past the published fix, or "
                    "the finding may be stale.")

        # Verification.
        if recommended is None:
            if not all_fixed:
                verification = RemediationVerification.no_known_fix
            elif prereleases and not stable:
                verification = RemediationVerification.partially_verified
            else:
                verification = RemediationVerification.unverified
        else:
            verification = RemediationVerification.verified
            if disagreement:
                verification = _cap(verification,
                                    RemediationVerification.partially_verified)
            if installed is None:
                verification = _cap(verification,
                                    RemediationVerification.unverified)
                limitations.append(
                    "Installed version is not recorded on the finding and "
                    "no lockfile version could be read; the "
                    "applicability of the recommended version could not "
                    "be confirmed.")
            elif installed_parsed is None:
                verification = _cap(verification,
                                    RemediationVerification.unverified)
                limitations.append(
                    f"Installed version {installed!r} could not be parsed "
                    "as a version; the recommendation could not be "
                    "checked against it.")
            if lockfile_status == "missing":
                verification = _cap(verification,
                                    RemediationVerification.partially_verified)
                limitations.append(
                    "No lockfile was found in the scanned tree; the "
                    "installed version could not be confirmed against "
                    "lockfile evidence.")
            elif lockfile_status == "unreadable":
                verification = _cap(verification,
                                    RemediationVerification.partially_verified)
            elif lockfile_status == "missing-package":
                verification = _cap(verification,
                                    RemediationVerification.partially_verified)
                limitations.append(
                    f"{package} was not found in the lockfile; the "
                    "installed version could not be confirmed.")
            elif lockfile_status == "mismatch":
                verification = _cap(verification,
                                    RemediationVerification.unverified)
                limitations.append(
                    f"Installed version {installed} in the finding does "
                    f"not match the lockfile version "
                    f"({lockfile_version}); the finding may be stale and "
                    "the recommendation may target the wrong version.")
            if ecosystem is None:
                verification = _cap(verification,
                                    RemediationVerification.partially_verified)
            if constraint_status in ("absent", "unknown"):
                verification = _cap(verification,
                                    RemediationVerification.partially_verified)
            elif constraint_status == "major-upgrade":
                verification = _cap(verification,
                                    RemediationVerification.partially_verified)
                limitations.append(
                    "The smallest applicable fix requires a major version "
                    "upgrade; compatibility with this project is unproven "
                    "— review breaking changes before upgrading.")
            # PD-13: a coverage gap for a corroborating member source
            # means the fixed-version claim rests on fewer sources
            # than the finding's source list suggests.
            gaps = sorted(s for s, cov in (finding.member_coverage or {}).items()
                          if cov == "gap")
            if gaps:
                verification = _cap(verification,
                                    RemediationVerification.partially_verified)
                limitations.append(
                    "Coverage gap on this scan for: " + ", ".join(gaps) +
                    "; the fixed version is corroborated by the "
                    "remaining sources only.")

        # Explanation / applicability text.
        if recommended is not None:
            if constraint_status == "satisfies":
                constraint_note = (
                    f"It satisfies the declared constraint ({constraint}), "
                    "so the manifest range needs no change.")
            elif constraint_status == "same-major":
                constraint_note = (
                    f"The declared constraint ({constraint}) is an exact "
                    f"pin, so the pin must be updated to {recommended}; "
                    "the upgrade stays on the same major line, which is "
                    "the smallest appropriate change.")
            elif constraint_status == "major-upgrade":
                constraint_note = (
                    "No fixed version exists on the installed major line, "
                    "so this requires a major version upgrade.")
            elif constraint_status == "absent":
                constraint_note = (
                    "No declared constraint was found for this package, so "
                    "compatibility with the project's declared range "
                    "could not be checked.")
            else:
                constraint_note = (
                    "The declared constraint could not be parsed, so "
                    "compatibility with it could not be checked.")
            explanation = (
                f"Upgrade {package} from {installed} to {recommended}. "
                f"{advisory} affects {installed}; {recommended} is "
                "recorded as a fixed version in the advisory data present "
                "in this scan. " + constraint_note)
            if alternatives:
                explanation += (" Other fixed versions recorded: "
                                + ", ".join(alternatives) + ".")
            explanation += (" The registry existence check (if run) only "
                            "confirms the version exists; it does not prove "
                            "the version contains the fix or is compatible.")
            title = f"Upgrade {package} to {recommended}"
        elif not all_fixed:
            explanation = (
                f"No fixed version for {advisory} is recorded in any "
                f"authoritative source present in this scan ({package} "
                f"{installed}). No upgrade can be recommended; monitor the "
                "advisory, and consider mitigating the exposure (for "
                "example, restricting what the vulnerable code can reach) "
                "until a fix is published.")
            title = f"No fixed version available for {package} ({advisory})"
        else:
            explanation = (
                f"No applicable fixed version for {advisory} could be "
                f"recommended for {package} {installed} from the advisory "
                "data present in this scan; see limitations.")
            title = f"No applicable fixed version for {package} ({advisory})"

        applicability = (
            f"{package} {installed} is installed and is affected by "
            f"{advisory} (reported by {', '.join(sources)}).")
        if lockfile_status == "confirmed":
            applicability += " The installed version matches package-lock.json."
        elif lockfile_status == "missing":
            applicability += (" No lockfile was present, so the installed "
                              "version is taken from the finding as-is.")
        if recommended is not None:
            applicability += (f" {recommended} is newer than the installed "
                              "version and is the smallest appropriate safe "
                              "upgrade among the fixed versions recorded in "
                              "this scan.")

        provenance: list[RemediationProvenance] = []
        for s in sources:
            vs = per_source_sorted.get(s) or []
            provenance.append(RemediationProvenance(
                source=s, advisory_id=advisory if _ADVISORY_RE.match(advisory) else None,
                url=advisory_url(advisory),
                reference=f"{s} advisory {advisory}",
                verified_at=now,
                version_info=(f"{s} reported fixed version(s): {', '.join(vs)}"
                              if vs else f"{s} named no fixed version")))
        patch = None
        registry_item = None
        if recommended is not None and ecosystem is not None:
            patch = (f"# Upgrade {package} to the fixed version, refresh "
                     f"the lockfile, and re-scan:\n"
                     f"{ecosystem.upgrade_command(package, recommended)}\n"
                     "# Then re-run the Vulnora scan to confirm the "
                     "finding is resolved.")
            registry_item = (ecosystem, package, recommended)
        remediation = Remediation(
            id=f"rem-{finding.id}", type="dependency-upgrade", title=title,
            explanation=explanation, applicability=applicability,
            verification=verification,
            affected_package=package, affected_file=finding.asset or None,
            affected_line=None,
            installed_version=installed,
            recommended_fixed_version=recommended,
            alternative_fixed_versions=alternatives,
            version_constraints=version_constraints,
            constraint_status=constraint_status,
            suggested_patch=patch,
            provenance=provenance, verified_at=now,
            limitations=limitations, sources=sources)
        return remediation, registry_item


    # -- config / application remediation (Stage 4) ------------------------
    # Verification for config/app findings: `verified` is NOT available
    # from scanner evidence alone (no authoritative fixed version
    # exists); `partially_verified` when the rule, file, and line are
    # all confirmed from project evidence, otherwise `unverified`. A
    # templated suggestion is never promoted to verified.
    def _config_verification(self, finding: "Finding") -> RemediationVerification:
        file, line = _primary_evidence(finding)
        if file and line is not None:
            return RemediationVerification.partially_verified
        return RemediationVerification.unverified

    def _config_provenance(self, finding: "Finding") -> list[RemediationProvenance]:
        return [RemediationProvenance(
            source=finding.source_scanner,
            advisory_id=finding.rule_id or None,
            reference=f"{finding.source_scanner} rule {finding.rule_id}",
            verified_at=self.now,
            version_info=(f"rule {finding.rule_id} matched in "
                          f"{finding.asset or 'unknown file'}"))]

    def _rls_001(self, finding: "Finding") -> Remediation:
        """SUPABASE-001: RLS disabled on a table. Distinct from 002/003:
        the fix is enabling RLS, not tightening a policy."""
        table = _table_from_finding(finding)
        file, line = _primary_evidence(finding)
        limitations: list[str] = [
            "Enabling RLS changes what every query can see: existing "
            "application code that relied on unrestricted access will "
            "start receiving empty results or errors until owner-scoped "
            "policies are added.",
        ]
        if table:
            schema, name = table
            qualified = f"{schema}.{name}" if schema else name
            title = f"Enable Row Level Security on table {name}"
            applicability = (
                f"Table {qualified} is created in {file}:{line} with no "
                "ENABLE ROW LEVEL SECURITY (finding "
                f"{finding.rule_id}). With RLS off, any authenticated "
                "client can read and write every row, and policies on "
                "this table are inert.")
            patch = (f"-- Enable RLS on {qualified} (add to a NEW migration; "
                     "do not edit the existing migration in place):\n"
                     f"ALTER TABLE {qualified} ENABLE ROW LEVEL SECURITY;\n\n"
                     "-- Then add an owner-scoped policy, e.g.:\n"
                     f"CREATE POLICY \"{name}_owner_all\" ON {qualified} FOR ALL\n"
                     "  USING (auth.uid() = user_id)\n"
                     "  WITH CHECK (auth.uid() = user_id);")
        else:
            title = "Enable Row Level Security on the affected table"
            applicability = (
                f"Finding {finding.rule_id} reports a table with RLS "
                f"disabled in {file}:{line}.")
            patch = None
            limitations.append(
                "No suggested patch included: the table name could not be "
                "determined from the finding evidence.")
        return self._base(
            finding, kind="config-change", title=title,
            explanation=("With RLS disabled, any authenticated client can "
                         "read and write every row of the table, and "
                         "policies on the table are inert until RLS is "
                         "enabled. Enabling RLS makes the database enforce "
                         "row-level checks on every query; the owner-scoped "
                         "policy then restricts each row to its owner."),
            applicability=applicability,
            verification=self._config_verification(finding),
            limitations=limitations, suggested_patch=patch,
            provenance=self._config_provenance(finding))

    def _rls_002(self, finding: "Finding") -> Remediation:
        """SUPABASE-002: USING (true) policy. Distinct from 001/003:
        RLS may be on, but this policy matches every row — the fix is
        tightening the predicate, not enabling RLS or adding WITH CHECK."""
        policy = _policy_from_finding(finding)
        file, line = _primary_evidence(finding)
        limitations: list[str] = []
        if policy:
            name, schema, table, op, statement = policy
            qualified = f"{schema}.{table}" if schema else table
            title = f"Replace the permissive USING (true) policy on {table}"
            applicability = (
                f"Policy \"{name}\" on {qualified} for {op.upper()} in "
                f"{file}:{line} uses USING (true), so every authenticated "
                "user can access every row it covers.")
            patch = None
            if "using (true)" in statement.lower():
                patch = (f"-- {file}:{line} — replace the permissive "
                         "predicate:\n"
                         f"-- current: {statement}\n"
                         f"CREATE POLICY \"{name}\" ON {qualified} FOR {op.upper()}\n"
                         "  USING (auth.uid() = user_id);")
            else:
                limitations.append(
                    "No suggested patch included: the policy statement in "
                    "the finding evidence does not contain the USING "
                    "(true) predicate it was flagged for.")
        else:
            title = "Replace the permissive USING (true) policy"
            applicability = (
                f"Finding {finding.rule_id} reports a policy using "
                f"USING (true) in {file}:{line}.")
            patch = None
            limitations.append(
                "No suggested patch included: the policy name, table, and "
                "statement could not be determined from the finding "
                "evidence.")
        return self._base(
            finding, kind="config-change", title=title,
            explanation=("USING (true) matches every row, so the policy "
                         "grants access to all rows it covers — row-level "
                         "isolation is effectively off for that operation. "
                         "Replacing it with an owner-scoped predicate "
                         "(auth.uid() = user_id) restricts each row to its "
                         "owner while keeping legitimate access working."),
            applicability=applicability,
            verification=self._config_verification(finding),
            limitations=limitations, suggested_patch=patch,
            provenance=self._config_provenance(finding))

    def _rls_003(self, finding: "Finding") -> Remediation:
        """SUPABASE-003: policy without WITH CHECK (or with WITH CHECK
        (true)). Distinct from 001/002: reads may be scoped, but a
        caller can set user_id to another user's id on write — the fix
        is adding a WITH CHECK clause, not enabling RLS."""
        policy = _policy_from_finding(finding)
        file, line = _primary_evidence(finding)
        limitations: list[str] = []
        if policy:
            name, schema, table, op, statement = policy
            qualified = f"{schema}.{table}" if schema else table
            title = f"Add WITH CHECK to the \"{name}\" policy on {table}"
            applicability = (
                f"Policy \"{name}\" on {qualified} for {op.upper()} in "
                f"{file}:{line} has no WITH CHECK clause, so a caller "
                "may be able to set user_id to another user's id on "
                "write.")
            corrected: str | None = None
            if re.search(r"(?i)with\s+check\s*\(\s*true\s*\)", statement):
                corrected = re.sub(
                    r"(?i)with\s+check\s*\(\s*true\s*\)",
                    "WITH CHECK (auth.uid() = user_id)", statement)
            elif "with check" not in statement.lower():
                corrected = (statement.rstrip().rstrip(";")
                             + " WITH CHECK (auth.uid() = user_id);")
            if corrected is not None and not corrected.rstrip().endswith(";"):
                corrected = corrected.rstrip() + ";"
            patch = None
            if corrected:
                patch = (f"-- {file}:{line} — add an ownership check to "
                         f"the \"{name}\" policy:\n"
                         f"-- current: {statement}\n{corrected}")
            else:
                limitations.append(
                    "No suggested patch included: the policy statement in "
                    "the finding evidence could not be transformed into a "
                    "corrected statement without guessing its shape.")
        else:
            title = "Add WITH CHECK to the affected policy"
            applicability = (
                f"Finding {finding.rule_id} reports a policy without "
                f"WITH CHECK in {file}:{line}.")
            patch = None
            limitations.append(
                "No suggested patch included: the policy name, table, and "
                "statement could not be determined from the finding "
                "evidence.")
        return self._base(
            finding, kind="config-change", title=title,
            explanation=("Without a WITH CHECK clause, the USING predicate "
                         "only constrains which rows a caller can SEE, not "
                         "which rows they can WRITE: a caller may be able "
                         "to create or reassign rows belonging to another "
                         "user. Adding WITH CHECK (auth.uid() = user_id) "
                         "makes the database verify ownership on write as "
                         "well as on read."),
            applicability=applicability,
            verification=self._config_verification(finding),
            limitations=limitations, suggested_patch=patch,
            provenance=self._config_provenance(finding))

    def _nextjs_001(self, finding: "Finding") -> Remediation:
        """VULNORA-NEXTJS-001: Server Action without auth. The snippet
        is built from the file actually read at scan time (the imported
        Supabase client binding); if the binding cannot be determined,
        the snippet is omitted rather than guessed."""
        file, line = _primary_evidence(finding)
        limitations: list[str] = []
        text = _read_tree_file(self.root, file) if file else ""
        client = _supabase_client_binding(text) or _client_from_evidence(finding)
        patch = None
        if client:
            patch = (f"// At the start of every Server Action in {file}, "
                     "verify the session first:\n"
                     f"const {{ data: {{ user }}, error }} = await {client}.auth.getUser();\n"
                     "if (error || !user) {\n"
                     "  throw new Error(\"Unauthorized\");\n"
                     "}\n"
                     "// Verify ownership of the target object (e.g. the "
                     "note's user_id equals user.id) before any read or "
                     "mutation, and reject otherwise.")
        else:
            limitations.append(
                "No suggested patch included: the Supabase client binding "
                f"could not be determined from {file}; the snippet needs "
                "the project's actual client variable name.")
        return self._base(
            finding, kind="code-change",
            title="Add an authentication and ownership check to the Server Action",
            explanation=("A Server Action is a public POST endpoint: "
                         "page-level auth does not protect it. Without a "
                         "session check at the start of the action, any "
                         "unauthenticated caller can invoke it, including "
                         "mutations it was meant to guard. Verifying the "
                         "session and the caller's ownership of the target "
                         "object before any mutation closes that path."),
            applicability=(f"Server Action in {file}:{line} contains no "
                           "auth check (no getUser / auth() / getSession "
                           f"call) — finding {finding.rule_id}."),
            verification=self._config_verification(finding),
            limitations=limitations, suggested_patch=patch,
            provenance=self._config_provenance(finding))

    def _nextjs_002(self, finding: "Finding") -> Remediation:
        """VULNORA-NEXTJS-002: API route handler without auth. The
        snippet uses the client binding and the response helper actually
        present in the file, read at scan time."""
        file, line = _primary_evidence(finding)
        limitations: list[str] = []
        method_m = re.search(r"API route (\w+) handler", finding.title or "")
        method = method_m.group(1) if method_m else "handler"
        text = _read_tree_file(self.root, file) if file else ""
        client = _supabase_client_binding(text) or _client_from_evidence(finding)
        patch = None
        # F-R1 (review): the privileged-client sentence must come from
        # evidence. The check flags mutating handlers unconditionally
        # (only GET handlers require supabaseServer), so a handler with
        # no service-role client at all is still a real 002 finding —
        # but the explanation must not claim it reads through a
        # privileged client. The sentence fires only when the file
        # actually read (or the finding's evidence) names the project's
        # service-role binding (supabaseServer) or a service_role
        # reference.
        evidence_text = "\n".join(
            e.excerpt or "" for e in finding.evidence or [])
        privileged = (
            "supabaseServer" in (text or "")
            or "supabaseServer" in evidence_text
            or re.search(r"(?i)service_role", text or "") is not None
            or re.search(r"(?i)service_role", evidence_text) is not None)
        explanation = (f"The {method} handler is a public endpoint: "
                       "without a verified session at its start, any "
                       "caller can invoke it. Verifying the session and "
                       "checking ownership of every object id in the "
                       "request before reading or mutating data closes "
                       "that path.")
        if privileged:
            explanation += (" Note this handler reads through a "
                            "privileged (service-role) client, so an "
                            "unauthenticated call reaches the database "
                            "with full privileges.")
        if client:
            if re.search(r"import\s*\{[^}]*NextResponse[^}]*\}", text or ""):
                reject = ("return NextResponse.json({ error: \"Unauthorized\" }, "
                          "{ status: 401 });")
            else:
                reject = ("return Response.json({ error: \"Unauthorized\" }, "
                          "{ status: 401 });")
            patch = (f"// At the start of the {method} handler in {file}, "
                     "verify the session first:\n"
                     f"const {{ data: {{ user }}, error }} = await {client}.auth.getUser();\n"
                     "if (error || !user) {\n"
                     f"  {reject}\n"
                     "}\n"
                     "// Check ownership of every object id in the request "
                     "before reading or mutating data.")
        else:
            limitations.append(
                "No suggested patch included: the Supabase client binding "
                f"could not be determined from {file}; the snippet needs "
                "the project's actual client variable name.")
        return self._base(
            finding, kind="code-change",
            title=f"Add an authentication check to the API route {method} handler",
            explanation=explanation,
            applicability=(f"{method} API route {file}:{line} has no auth "
                           f"check — finding {finding.rule_id}."),
            verification=self._config_verification(finding),
            limitations=limitations, suggested_patch=patch,
            provenance=self._config_provenance(finding))

    # -- secret remediation --------------------------------------------------
    def _service_role(self, finding: "Finding") -> Remediation:
        """Service-role exposure (canonical or single): the key bypasses
        RLS entirely. Covers secret exposure + credential rotation +
        moving the key server-side. No code snippet rotates a key — the
        snippet is the server-only variable layout, built from the key
        name actually on the finding."""
        file, line = _primary_evidence(finding)
        key_name = finding.key_name
        files = sorted({(e.file, e.line) for e in finding.evidence or [] if e.file})
        evidence_refs = ", ".join(
            f"{f}:{ln}" if ln is not None else f for f, ln in files)
        limitations = [
            "Rotation cannot be verified from scan evidence — confirm in "
            "the Supabase dashboard that the old key is revoked.",
            "Removing the key from repository history requires a history "
            "rewrite (e.g. git filter-repo); rotation alone does not "
            "remove it from past commits.",
        ]
        patch = None
        if key_name:
            server_name = (key_name[len("NEXT_PUBLIC_"):]
                           if key_name.startswith("NEXT_PUBLIC_") else key_name)
            remove_step = (
                f"# 2. Delete {key_name} from .env.local and from every "
                "client bundle."
                if key_name.startswith("NEXT_PUBLIC_") else
                f"# 2. Remove {key_name} from any client-reachable code "
                "and from .env files that ship to the browser.")
            patch = (f"# 1. Rotate the key in the Supabase dashboard, then "
                     "store the NEW key\n"
                     "#    server-only (no NEXT_PUBLIC_ prefix) in .env.local:\n"
                     f"{server_name}=<paste the rotated key here>\n"
                     f"{remove_step}\n"
                     "# 3. Use the key only in server-only code (Route "
                     "Handlers, Server Actions, server components) — never "
                     "in client-side code.")
        else:
            limitations.append(
                "No suggested patch included: the key name could not be "
                "determined from the finding evidence.")
        applicability = (
            "Service-role key exposed to the browser"
            + (f" ({key_name})" if key_name else "")
            + (f" — evidence: {evidence_refs}." if evidence_refs else "."))
        return self._base(
            finding, kind="secret-rotation",
            title="Remove the service-role key from browser-exposed code and rotate it",
            explanation=("A Supabase service-role key bypasses Row Level "
                         "Security entirely: anyone who obtains it has full "
                         "database access. This key is exposed to the "
                         "browser (NEXT_PUBLIC_ prefix and/or referenced in "
                         "client-side code), so it must be treated as "
                         "compromised: rotate it, keep the new key "
                         "server-only, and never ship it in client "
                         "JavaScript."),
            applicability=applicability,
            verification=self._config_verification(finding),
            limitations=limitations, suggested_patch=patch,
            provenance=self._config_provenance(finding))

    def _secret(self, finding: "Finding") -> Remediation:
        """Generic secret remediation (Gitleaks / Trivy secret rules, and
        Semgrep hardcoded-secret rules). An anon key is public by design
        — the remediation says so instead of demanding a pointless
        rotation — while a non-public credential gets rotation +
        history removal + secret-manager guidance."""
        file, line = _primary_evidence(finding)
        key_name = finding.key_name
        rule = finding.canonical_rule or finding.rule_id or "secret"
        is_anon = bool(key_name) and "ANON" in key_name.upper()
        is_next_public = bool(key_name) and key_name.startswith("NEXT_PUBLIC_")
        limitations = [
            "Rotation cannot be verified from scan evidence — confirm the "
            "old value is revoked at the issuing service.",
            "Removing the value from repository history requires a "
            "history rewrite (e.g. git filter-repo); rotation alone does "
            "not remove it from past commits.",
            "No suggested patch included: credential rotation is an "
            "operational step, not a code change.",
        ]
        if is_anon:
            title = "Confirm the anon key is public-by-design and RLS protects the data"
            explanation = (
                "The credential is a Supabase anon key, which is public by "
                "design and is meant to ship in client code — it is not a "
                "privileged credential, so rotation is not the fix. What "
                "matters is that the anon key alone grants no access "
                "beyond what Row Level Security allows: verify RLS is "
                "enabled with owner-scoped policies on every table it can "
                "reach. If this value is NOT the public anon key, rotate "
                "it immediately, remove it from the repository history, "
                "and move it to a secret manager.")
        else:
            title = (f"Rotate the exposed credential ({key_name})"
                     if key_name else "Rotate the exposed credential")
            explanation = (
                "The credential was found committed in the repository. "
                "Anyone with repository access — now or in the future, "
                "including via history — can use it. Rotate it, remove it "
                "from the repository history, and move it to a secret "
                "manager / environment variable that is never committed.")
            if is_next_public:
                explanation += (
                    " It is defined with the NEXT_PUBLIC_ prefix, so its "
                    "value is embedded in client JavaScript: remove the "
                    "prefix and keep the value server-only.")
        applicability = (
            f"Secret rule {rule} matched"
            + (f" ({key_name})" if key_name else "")
            + f" in {file}:{line}.")
        return self._base(
            finding, kind="secret-rotation", title=title,
            explanation=explanation, applicability=applicability,
            verification=self._config_verification(finding),
            limitations=limitations, suggested_patch=None,
            provenance=self._config_provenance(finding))

    # -- Semgrep (generic) and fallback --------------------------------------
    def _semgrep_generic(self, finding: "Finding") -> Remediation:
        """Vulnora-owned Semgrep rules without a dedicated template: the
        finding already carries the rule's remediation guidance, which
        becomes the structured explanation. A snippet is included only
        when it can be derived from the evidence (dangerouslySetInnerHTML
        with an extractable variable); otherwise it is omitted with a
        reason."""
        file, line = _primary_evidence(finding)
        rule = (finding.rule_id or "").removeprefix("rules.")
        limitations: list[str] = []
        patch = None
        if "dangerously" in rule:
            var = None
            for e in finding.evidence or []:
                m = re.search(r"__html:\s*([A-Za-z_$][\w$]*)", e.excerpt or "")
                if m:
                    var = m.group(1)
                    break
            if var:
                patch = ("// Render the value as escaped text instead of "
                         "raw HTML:\n"
                         f"<div>{{{var}}}</div>")
            else:
                limitations.append(
                    "No suggested patch included: the rendered variable "
                    "could not be determined from the finding evidence.")
        else:
            limitations.append(
                "No suggested patch included: no concrete snippet can be "
                "derived from the available evidence without guessing the "
                "surrounding code.")
        explanation = (finding.description or finding.title or "")
        if finding.remediation:
            explanation = (explanation + " Recommended fix: "
                           + finding.remediation) if explanation else finding.remediation
        return self._base(
            finding, kind="code-change",
            title=f"Fix the {rule} issue in {file}" if file else f"Fix the {rule} issue",
            explanation=explanation,
            applicability=(f"Semgrep rule {rule} matched in {file}:{line} "
                           f"— finding {finding.rule_id}."),
            verification=self._config_verification(finding),
            limitations=limitations, suggested_patch=patch,
            provenance=self._config_provenance(finding))

    def _generic(self, finding: "Finding") -> Remediation:
        """No rule-specific template exists: an explicit record of why
        none could be produced, not a silent omission."""
        file, line = _primary_evidence(finding)
        limitations = [
            f"No remediation template exists for rule {finding.rule_id}; "
            "no specific fix can be recommended from scan evidence alone. "
            "Review the finding evidence and apply a fix manually; do not "
            "treat this remediation as verified.",
        ]
        if not finding.category and not finding.evidence:
            # A resolved finding carried from history: only summary data
            # (title, asset, rule) survives in the record, so no
            # specific remediation could be derived at all.
            limitations.append(
                "This is a resolved finding carried from history; only "
                "summary data survives in its record, so the remediation "
                "cannot be more specific than the finding itself.")
        verification = (RemediationVerification.not_applicable
                        if finding.severity.value == "info"
                        else RemediationVerification.unverified)
        return self._base(
            finding, kind="generic",
            title=f"No rule-specific remediation available for {finding.rule_id}",
            explanation=((finding.description or finding.title or "")
                         + " No remediation template exists for this rule, "
                           "so no specific fix can be recommended from scan "
                           "evidence alone."),
            applicability=(f"Finding {finding.rule_id} in {file}:{line}."
                           if file else f"Finding {finding.rule_id}."),
            verification=verification,
            limitations=limitations, suggested_patch=None,
            provenance=self._config_provenance(finding))


def _constraint_status_for(version: str, constraint: str | None,
                           installed_parsed: tuple | None) -> str:
    """Constraint status for one chosen version: "satisfies" when it
    meets the declared range, "same-major" when it stays on the
    installed major line, "major-upgrade" otherwise."""
    if constraint is not None and _parse_range(constraint) is not None:
        if satisfies_range(version, constraint) is True:
            return "satisfies"
    if installed_parsed is not None and parse_version(version)[0] == installed_parsed[0]:
        return "same-major"
    return "major-upgrade"


def _select_recommended(stable: list[str], constraint: str | None,
                        installed_parsed: tuple | None
                        ) -> tuple[str, str]:
    """Smallest appropriate safe upgrade + constraint status.

    Preference order: (1) the smallest fixed version satisfying the
    declared constraint; (2) the smallest fixed version on the same
    major line as the installed version (the declared constraint —
    typically an exact pin — must then be updated); (3) the smallest
    fixed version overall (a major upgrade)."""
    if constraint is not None and _parse_range(constraint) is not None:
        satisfying = [v for v in stable
                      if satisfies_range(v, constraint) is True]
        if satisfying:
            return satisfying[0], "satisfies"
    if installed_parsed is not None:
        same_major = [v for v in stable
                      if parse_version(v)[0] == installed_parsed[0]]
        if same_major:
            return same_major[0], "same-major"
    return stable[0], "major-upgrade"


# Rule-specific templates (Stage 4). VULNORA-NEXTJS-004 was removed in
# validation (it double-counted 001/002); there is deliberately no
# template for it. VULNORA-NEXTJS-003 routes through the service-role /
# secret builders above, not this table.
_CONFIG_BUILDERS = {
    "VULNORA-SUPABASE-001": RemediationEngine._rls_001,
    "VULNORA-SUPABASE-002": RemediationEngine._rls_002,
    "VULNORA-SUPABASE-003": RemediationEngine._rls_003,
    "VULNORA-NEXTJS-001": RemediationEngine._nextjs_001,
    "VULNORA-NEXTJS-002": RemediationEngine._nextjs_002,
}
