"""Normalized finding schema (Pydantic v2) — maps cleanly to Postgres later.

Severity != confidence. Provenance is explicit:
  deterministic  — a deterministic scanner produced this (semgrep/trivy/osv/gitleaks)
  vulnora-check  — a Vulnora-owned deterministic check (regex/SQL parsing, no LLM)
  human-verified — set only by a human in the dashboard (prototype: never auto-set)
"""
from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, model_validator

from .remediation import Remediation
from .risk import RiskAssessment, cvss_disagreement_for

logger = logging.getLogger(__name__)


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class Confidence(str, Enum):
    verified = "verified"        # deterministic retest / two independent sources
    corroborated = "corroborated"  # >=2 independent sources agree
    single_source = "single-source"
    hypothesis = "hypothesis"    # AI only — not used in this prototype (no AI)


class Provenance(str, Enum):
    deterministic = "deterministic"
    vulnora_check = "vulnora-check"
    human_verified = "human-verified"


class Evidence(BaseModel):
    file: str = ""
    line: Optional[int] = None
    excerpt: str = ""  # already redacted by privacy.redact_text before construction
    scanner_rule_id: str = ""
    # Phase 5 (PD-12/PD-13): False = carried forward from history, not
    # observed this scan. Default True so old evidence validates.
    observed_this_scan: bool = True


class FindingGroup(BaseModel):
    """Phase 5 (PD-2b, §4.3): findings grouped, not merged (e.g. RLS
    checks on one table). A group never changes summary.total; members
    keep their own severity/disposition/lifecycle."""
    id: str            # 16-hex sha256("group|" + group_key)[:16]
    kind: str          # "rls-table" | "related-checks" | ...
    key: str           # human-readable group key, e.g. "rls:notes:001_init.sql"
    title: str         # e.g. "Row Level Security not enforced on table notes"
    member_ids: list[str] = Field(default_factory=list)       # L1 finding ids, sorted
    member_rule_ids: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    title: str
    description: str
    category: str
    severity: Severity
    confidence: Confidence
    cwe: Optional[str] = None
    cve: Optional[str] = None
    # Dependency provenance (added in validation pass): the scanner-reported
    # package/version/fix and CVSS, so severity can be checked, not trusted.
    # cvss_score is the GHSA score where Trivy/OSV report one; nvd_score is
    # the NVD score when it differs. cvss_source names the authority used
    # for `severity` ("ghsa" for Trivy/OSV dependency findings).
    package: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_source: Optional[str] = None
    nvd_score: Optional[float] = None
    # Phase 7: CVSS provenance. The vector string and its version are
    # recorded per authority (ghsa / nvd / osv) instead of discarding
    # them at parse time; a V4 score is never stored indistinguishably
    # from a V3 score. cvss_by_authority values are
    # {score, version, vector, authority} (see risk.cvss_detail_entry);
    # score is None when the authority reported only a vector (OSV).
    # cvss_disagreement is a structured flag (spread >= 1.0 across all
    # recorded numeric scores, see risk.cvss_disagreement_for) with
    # the spread in cvss_disagreement_amount — the 10 fixture findings
    # with |GHSA - NVD| >= 1.0 are visible as data now, not prose.
    cvss_vector: Optional[str] = None  # vector behind cvss_score
    cvss_version: Optional[str] = None  # e.g. "3.1" / "4.0", parsed from the vector
    cvss_by_authority: dict[str, dict] = Field(default_factory=dict)
    cvss_disagreement: bool = False
    cvss_disagreement_amount: Optional[float] = None
    # Phase 7: every CVE/GHSA alias the finding was reported under
    # (OSV aliases beyond the first CVE, which used to be dropped).
    cve_aliases: list[str] = Field(default_factory=list)
    owasp: Optional[str] = None  # e.g. "A01:2025", "API1:2023"
    asset: str = ""  # sanitized relative path
    source_scanner: str
    rule_id: str
    evidence: list[Evidence] = Field(default_factory=list)
    impact: str = ""
    remediation: str = ""
    status: str = "open"  # open | acknowledged | resolved | false-positive (human-set only)
    # Phase 4 (audit §5.1/§14a): automated lifecycle, human-disposition
    # mirror, contributing scanners, line-drift investigation metadata.
    # All declared Pydantic fields with defaults so they survive
    # model_validate and Phase 3 cache round-trips (correction A).
    lifecycle: str = "existing"  # new | existing | resolved | reappeared
    disposition: str = "open"  # mirror of status, plus "unknown" (corrupt-recovery)
    disposition_unrecoverable: bool = False
    sources: list[str] = Field(default_factory=list)
    possible_previous_id: Optional[str] = None  # D2, investigation-only
    # §7.4 assessment-surface flag: manually-resolved finding reappeared.
    reappeared_despite_manual_resolution: bool = False
    provenance: Provenance
    first_seen: str
    last_seen: str
    # Phase 5 (PD-5, §4.6): canonical-issue / union-merge fields. All
    # optional with defaults so old assessments and cache entries
    # validate (Correction A precedent). No `evidence_truncated` field
    # exists by design (PD-12: complete evidence union, no storage cap).
    canonical_id: Optional[str] = None       # 16-hex sha256(canonical key)[:16]; None = no merge
    canonical_key: Optional[str] = None      # redacted human-readable key (token-bearing, never raw secret)
    canonical_rule: Optional[str] = None     # aliased rule class (PD-9)
    credential_token: Optional[str] = None   # 16-hex HMAC credential token (PD-11); None = unresolved
    key_name: Optional[str] = None           # secret identifier as reported (metadata, NOT identity)
    contributing_rule_ids: list[str] = Field(default_factory=list)
    cvss_by_source: dict[str, float] = Field(default_factory=dict)
    fixed_versions: list[str] = Field(default_factory=list)
    remediations: list[str] = Field(default_factory=list)
    severities_by_source: dict[str, str] = Field(default_factory=dict)
    severity_disagreement: bool = False
    cwes: list[str] = Field(default_factory=list)
    merged_from: list[dict] = Field(default_factory=list)
    disposition_conflict: list[dict] = Field(default_factory=list)
    member_coverage: dict[str, str] = Field(default_factory=dict)
    group_id: Optional[str] = None
    related_finding_ids: list[str] = Field(default_factory=list)
    # Phase 6 (Stage 2): structured remediation, computed post-merge by
    # remediation.RemediationEngine and attached in __main__.cmd_scan.
    # Optional with default None so old assessments and v2 cache entries
    # validate (no cache format bump — cache entries never carry it, see
    # remediation.py). Never inherited from a member on merge.
    remediation_detail: Optional[Remediation] = None
    # Phase 6 (Stage 8): human remediation state, overlaid from the
    # history.json record at scan time by history.apply_scan (a READ
    # overlay only — a scan never writes state; the only scan-driven
    # change is the completed -> reopened rule in apply_scan, which
    # mutates the record before the overlay reads it). Plain string
    # default "not_started" — the disposition pattern — so old
    # assessments and v2 cache entries validate with no format bump.
    # The value is one of history.REMEDIATION_STATES; it is NOT
    # validated here (normalize must not import history — history
    # imports normalize), because apply_scan only ever copies values
    # that ensure_remediation_state already validated. The report
    # renders the stored value literally (report.py), so an unset
    # finding shows "not_started" and a set one its stored state;
    # the "not started" fallback in report.py now fires only for
    # finding dicts that lack the key entirely (old assessment JSONs).
    remediation_state: str = "not_started"
    remediation_state_updated_at: Optional[str] = None
    # Phase 7: deterministic risk assessment, computed post-merge by
    # risk.RiskEngine (like Phase 6 remediation) and attached in
    # __main__.cmd_scan before history.apply_scan, so the history
    # record stores it and resolved findings carry it back. Optional
    # with default None so old assessments and v2 cache entries
    # validate; never cached (cache stores per-scanner L1 findings
    # only), never inherited from a member on merge. Severity is
    # untouched by risk — RiskAssessment.severity is a snapshot, and
    # the live severity field is never rewritten.
    risk: Optional[RiskAssessment] = None

    @model_validator(mode="before")
    @classmethod
    def _sync_status_disposition(cls, data):
        """PD-8 (§4.12): `disposition` is canonical; `status` is a
        deprecated alias kept in sync. On load: old JSONs with only
        `status` get `disposition` copied from it; if both are present
        and disagree, `disposition` wins and `status` is overwritten,
        with a warning logged."""
        if isinstance(data, dict):
            data = dict(data)
            disp = data.get("disposition")
            stat = data.get("status")
            if disp is None and stat is not None:
                data["disposition"] = stat
            elif disp is not None and stat is not None and disp != stat:
                logger.warning(
                    "Finding %s: status %r disagrees with disposition %r; "
                    "disposition wins and status was synced to match.",
                    data.get("id"), stat, disp)
                data["status"] = disp
        return data

    def __setattr__(self, name, value):
        """Keep `status`/`disposition` in sync on direct assignment too
        (Pydantic does not validate on assignment by default). The
        assigned field wins; the mirror is set only when it differs, so
        the recursion terminates after one step."""
        super().__setattr__(name, value)
        if name in ("status", "disposition"):
            other = "disposition" if name == "status" else "status"
            try:
                current = self.__dict__.get(other)
            except Exception:
                return
            if current is not None and current != value:
                object.__setattr__(self, other, value)

    @staticmethod
    def fingerprint(source_scanner: str, rule_id: str, asset: str, line: Optional[int]) -> str:
        # Stable across runs. Key is (rule, asset, line-when-known):
        # scanner-independent, so two scanners reporting the same rule/CVE
        # merge into one finding and corroborate each other (dependency
        # findings have line=None, so they still merge). Including the line
        # when it is known keeps distinct occurrences apart — e.g. two
        # different secrets in the same file, or two policies in one
        # migration — which the old (rule, asset) key wrongly merged.
        raw = f"{rule_id}|{asset}|{line if line is not None else ''}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @classmethod
    def new(cls, *, title, description, category, severity, confidence, source_scanner,
            rule_id, asset="", cwe=None, cve=None, owasp=None, evidence=None,
            impact="", remediation="", provenance=Provenance.deterministic,
            package=None, installed_version=None, fixed_version=None,
            cvss_score=None, cvss_source=None, nvd_score=None,
            cvss_vector=None, cvss_version=None, cvss_by_authority=None,
            cve_aliases=None, cwes=None,
            disposition=None, status=None, credential_token=None,
            key_name=None, canonical_rule=None) -> "Finding":
        now = datetime.now(timezone.utc).isoformat()
        line = evidence[0].line if evidence else None
        # PD-8: disposition is canonical; status is the deprecated alias.
        # Set both to the same value on every construction.
        disp = disposition if disposition is not None else (
            status if status is not None else "open")
        # Phase 7: a single finding's CVSS disagreement is its own
        # GHSA-vs-NVD spread (a Trivy finding carries both scores).
        _dis, _amt = cvss_disagreement_for(
            [cvss_score, nvd_score] +
            [((cvss_by_authority or {}).get(a) or {}).get("score")
             for a in ("ghsa", "nvd", "osv")])
        return cls(
            id=cls.fingerprint(source_scanner, rule_id, asset, line),
            title=title, description=description, category=category,
            severity=severity, confidence=confidence, cwe=cwe, cve=cve, owasp=owasp,
            asset=asset, source_scanner=source_scanner, rule_id=rule_id,
            evidence=evidence or [], impact=impact, remediation=remediation,
            provenance=provenance, first_seen=now, last_seen=now,
            package=package, installed_version=installed_version,
            fixed_version=fixed_version, cvss_score=cvss_score,
            cvss_source=cvss_source, nvd_score=nvd_score,
            cvss_vector=cvss_vector, cvss_version=cvss_version,
            cvss_by_authority=dict(cvss_by_authority or {}),
            cvss_disagreement=_dis, cvss_disagreement_amount=_amt,
            cve_aliases=list(cve_aliases or []),
            cwes=list(cwes or ([cwe] if cwe else [])),
            status=disp, disposition=disp,
            credential_token=credential_token, key_name=key_name,
            canonical_rule=canonical_rule,
        )


# Phase 5 (PD-9, §4.5): rule-id aliasing. The alias table lives HERE in
# normalize.py, not in scanners.py — a deliberate choice: the canonical-rule
# lookup and the dependency alias-set / canonical-key helpers are pure
# functions that the Stage 5 L2 canonical pass reuses, while scanners.py
# only populates `canonical_rule` at parse time. A scanner that renames a
# rule therefore needs one table entry here, not a parser change.
SECRET_RULE_ALIASES: dict[tuple[str, str], str] = {
    ("trivy", "jwt-token"): "secret-jwt",
    ("trivy", "jwt"): "secret-jwt",  # bridge-era stored rule_id (Stage 3
    # Option A bridge): a stale v2 cache entry still carries "jwt" for a
    # Trivy secret, and the Stage 5 L2 recompute (§4.5/§5.2) maps it to
    # the same class as the native "jwt-token" — exact, not a guess.
    ("gitleaks", "jwt"): "secret-jwt",
}

# Canonical scanner order, shared with scanners.py (which re-exports it as
# CANONICAL_ORDER). Defined here so dedupe()'s deterministic tie-breaks do
# not create a scanners <-> normalize import cycle.
CANONICAL_SCANNER_ORDER = ("gitleaks", "semgrep", "trivy", "osv-scanner", "vulnora-check")


def canonical_rule_for(source_scanner: str, native_rule_id: str) -> str | None:
    """Map a scanner-native rule id to its canonical rule class (PD-9).

    - Exact alias-table hit wins (Trivy `jwt-token` and Gitleaks `jwt`
      are the same secret class, `secret-jwt`).
    - Semgrep: strip the `rules.` namespace prefix; the stored `rule_id`
      is unchanged (fingerprint stability).
    - Any other Trivy/Gitleaks secret rule maps to itself — its own
      canonical rule. There is NO silent `jwt` fallback: a non-JWT
      secret must never merge with JWT findings.
    - Other scanners / empty ids: None (no canonical rule known).

    Callers invoke this only for secret findings (Trivy/Gitleaks) and
    for Semgrep findings; dependency findings use the alias set below,
    not `canonical_rule`."""
    if not native_rule_id:
        return None
    alias = SECRET_RULE_ALIASES.get((source_scanner, native_rule_id))
    if alias is not None:
        return alias
    if source_scanner == "semgrep":
        return (native_rule_id[len("rules."):]
                if native_rule_id.startswith("rules.") else native_rule_id)
    if source_scanner in ("trivy", "gitleaks"):
        return native_rule_id
    return None


def dependency_alias_set(*ids) -> tuple[str, ...]:
    """Sorted tuple of distinct CVE/GHSA identifiers from the given ids
    (a finding's rule_id, its cve field, its aliases, its contributing
    rule ids — each argument may be one id or a list/tuple/set of ids).
    Non-CVE/GHSA ids are dropped: the dependency canonical key (§4.2) is
    defined over the CVE/GHSA alias set only. Two findings share a
    dependency canonical key only when their alias sets are EQUAL — an
    OSV GHSA with no CVE alias ({GHSA-…}) therefore never merges with a
    Trivy CVE ({CVE-…}), while two findings reporting the same GHSA do."""
    out: set[str] = set()
    for item in ids:
        values = item if isinstance(item, (list, tuple, set)) else (item,)
        for value in values:
            if isinstance(value, str) and value.startswith(("CVE-", "GHSA-")):
                out.add(value)
    return tuple(sorted(out))


def dependency_canonical_key(alias_set, normalized_asset: str) -> str:
    """Dependency canonical key (§4.2):
    `cve:{CVE-…,GHSA-…}:<repo-relative asset>`. The asset must already be
    repo-relative on both sides (Trivy's `_rel` target; OSV's source path
    normalized the same way in scanners.py) — a basename on one side and
    a relative path on the other would never match."""
    return "cve:{" + ",".join(alias_set) + "}:" + (normalized_asset or "")


# --- Phase 5 Stage 5 (PD-1/PD-2/PD-3, §4.1/§4.2): the L2 canonical pass ---

RLS_RULE_IDS = ("VULNORA-SUPABASE-001", "VULNORA-SUPABASE-002",
                "VULNORA-SUPABASE-003")

# Key prefixes that identify a mergeable canonical class (service-role,
# secret, dependency). Any other canonical key is a bare L1 fingerprint
# (auth checks, RLS, Semgrep custom rules, misconfigurations) and is
# never merged — L1 ids are unique after dedupe(), so a fingerprint-keyed
# group always has exactly one member anyway.
_MERGEABLE_KEY_PREFIXES = ("service-role:", "secret:", "cve:{")


def _is_service_role(finding: Finding) -> bool:
    """Service-role exposure (one underlying credential shipped to the
    browser): the VULNORA-NEXTJS-003 check, the Semgrep service-role
    rule, or any secret whose key name contains SERVICE_ROLE
    (Gitleaks/Trivy). The key name is only the class signal here —
    identity is the credential token (§4.10), never the name."""
    if finding.rule_id == "VULNORA-NEXTJS-003":
        return True
    if (finding.source_scanner == "semgrep"
            and "service-role" in (finding.rule_id or "").lower()):
        return True
    if (finding.canonical_rule or "") == "vulnora-supabase-service-role-in-code":
        return True
    return "SERVICE_ROLE" in (finding.key_name or "").upper()


def _recompute_canonical_rule(finding: Finding) -> None:
    """Coordinator decision (Stage 5, §4.5/§5.2): a warm scan can serve
    a pre-Stage-3 v2 cache entry whose finding has canonical_rule=None
    (stored before Stage 3 populated it). The L2 pass recomputes it
    from (source_scanner, rule_id) — canonical_rule is a pure function
    of that pair, so the recomputation is exact, not a guess — and sets
    it on the finding so stored output is complete. Only the classes
    Stage 3 populated at parse time are recomputed (Semgrep findings,
    and Gitleaks/Trivy secrets); dependency/misconfiguration findings
    never carried a canonical_rule and still do not. The alias table
    also maps the bridge-era Trivy rule_id "jwt" to "secret-jwt", so a
    stale cached Trivy finding recomputes exactly."""
    if finding.canonical_rule is not None:
        return
    if finding.source_scanner == "semgrep" or (
            finding.category == "secret"
            and finding.source_scanner in ("gitleaks", "trivy")):
        recomputed = canonical_rule_for(finding.source_scanner, finding.rule_id)
        if recomputed is not None:
            finding.canonical_rule = recomputed


def canonical_key_for(finding: Finding) -> str | None:
    """Canonical issue key (§4.2, PD-3) for one L1 finding, or None
    when the finding must never merge (unresolved credential).

    - Service-role: "service-role:<credential_token>:browser-exposed"
      (coarse channel, Q2). None when the token is None.
    - Dependency: "cve:{CVE-…,GHSA-…}:<repo-relative asset>" — the
      alias set is derived from (rule_id, cve, contributing_rule_ids)
      per the Stage 3/4 decision (no stored aliases field; only
      CVE-/GHSA- prefixes count). An empty alias set -> fingerprint.
    - Secret: "secret:<canonical_rule>:<credential_token>:<file>" —
      file-scoped and line-drift tolerant (no line in the key). None
      when the token is None.
    - Everything else (auth checks 001/002, RLS, Semgrep custom
      rules, misconfigurations): the L1 fingerprint — no merge by
      construction, since L1 ids are unique after dedupe().

    Side effect (coordinator decision, §4.5/§5.2): recomputes
    canonical_rule from (source_scanner, rule_id) when it is missing
    (stale v2 cache entry) before key derivation; see
    _recompute_canonical_rule."""
    _recompute_canonical_rule(finding)
    if _is_service_role(finding):
        if finding.credential_token is None:
            return None
        return f"service-role:{finding.credential_token}:browser-exposed"
    if finding.category == "dependency":
        alias_set = dependency_alias_set(
            finding.rule_id, finding.cve, finding.contributing_rule_ids)
        if not alias_set:
            return finding.id
        return dependency_canonical_key(alias_set, finding.asset)
    if finding.category == "secret":
        if finding.credential_token is None:
            return None
        if not finding.canonical_rule:
            return finding.id
        return (f"secret:{finding.canonical_rule}:"
                f"{finding.credential_token}:{finding.asset}")
    return finding.id


_RLS_TABLE_PATTERNS = (
    re.compile(r"create\s+policy\b.*?on\s+(?:public\.)?(\w+)",
               re.IGNORECASE | re.DOTALL),
    re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?(\w+)",
               re.IGNORECASE),
    re.compile(r"table\s+'(\w+)'", re.IGNORECASE),
    re.compile(r"on\s+'(\w+)'", re.IGNORECASE),
    re.compile(r"\bon\s+(?:public\.)?(\w+)", re.IGNORECASE),
)


def _rls_table(finding: Finding) -> str | None:
    """Table name for an RLS finding, from its evidence excerpts then
    its title (the 002 title carries no table; the policy line does)."""
    haystacks = [e.excerpt for e in finding.evidence] + [finding.title]
    for text in haystacks:
        for pattern in _RLS_TABLE_PATTERNS:
            m = pattern.search(text or "")
            if m:
                return m.group(1)
    return None


def _group_id(group_key: str) -> str:
    return hashlib.sha256(f"group|{group_key}".encode()).hexdigest()[:16]


def canonical_merge(findings: list[Finding]) -> tuple[list[Finding], list[FindingGroup]]:
    """L2 canonical pass (§4.1/§4.2, PD-1/PD-2/PD-3): group L1 findings
    by canonical key and merge each mergeable group into one canonical
    finding; link non-merged findings into FindingGroups without
    merging (RLS; unresolved secrets).

    A merged canonical finding REPLACES its members in the findings
    array (totals change only for the approved collapse):
    id = canonical_id = sha256(canonical key)[:16], canonical_key set,
    merged_from lists ALL member ids including the winner (Stage 4
    deviation — needed for the §9 invariant), and
    contributing_rule_ids/sources/evidence/severity/CVSS/fixed
    versions/remediations follow the §4.4 union rules via the Stage 4
    _merge_group helper (not re-implemented here).

    Stage 5 clarification (recorded in §4.1a/§4.2): a secret /
    service-role group with a SINGLE L1 member still produces a
    canonical finding. Canonical identity for secrets is a pure
    function of the canonical key and must not depend on how many
    producers reported this scan or on cache warmth: a stale v2 cache
    entry L1-merges the Gitleaks+Trivy secret pair into one member,
    while a fresh parse yields two — both must produce the same
    canonical id, or the finding's id (and lifecycle) would flip with
    cache state. The spec already assumes this: §4.7 names the old
    anon L1 id cb26ebbe as joining id_aliases in Stage 6, i.e. the
    anon finding IS a canonical finding on every scan. Dependency
    singletons stay fingerprint-identified: L1 already unifies
    Trivy+OSV under one CVE id, so no L2 identity is needed until
    >=2 members share a key (and re-keying every dependency finding
    would churn history for no grouping gain).

    Unmerged findings keep their L1 fingerprint id and canonical_id
    None (fingerprint-keyed classes, dependency singletons, and
    unresolved credentials). Unresolved findings (canonical key None)
    never merge; same-key-name unresolved secrets in one file are
    grouped as related, never merged."""
    keys: dict[str, str | None] = {f.id: canonical_key_for(f) for f in findings}
    by_key: dict[str, list[Finding]] = {}
    key_order: list[str] = []
    for f in findings:
        key = keys[f.id]
        if key is None:
            continue
        if key not in by_key:
            by_key[key] = []
            key_order.append(key)
        by_key[key].append(f)

    def _canonicalizes(key: str, members: list[Finding]) -> bool:
        # Multi-member groups merge only for a mergeable class key.
        # A single-member secret/service-role group still canonicalizes
        # (see docstring); a single-member dependency group does not.
        if len(members) >= 2:
            return key.startswith(_MERGEABLE_KEY_PREFIXES)
        return key.startswith(("service-role:", "secret:"))

    member_to_merged: dict[str, Finding] = {}
    first_member_ids: set[str] = set()
    for key in key_order:
        members = by_key[key]
        if not _canonicalizes(key, members):
            continue
        # Snapshot member identity BEFORE _merge_group: the survivor
        # object IS members[0], so mutating merged.id below would
        # otherwise rewrite one member's id inside the invariant check.
        member_ids = {m.id for m in members}
        member_rule_ids = {m.rule_id for m in members}
        merged = _merge_group(members)
        canonical_id = hashlib.sha256(key.encode()).hexdigest()[:16]
        merged.id = canonical_id
        merged.canonical_id = canonical_id
        merged.canonical_key = key
        # _merge_group leaves rule_id on members[0]; the canonical
        # finding's rule_id is the deterministic winner's (max severity,
        # canonical scanner order), never input-order dependent.
        merged.rule_id = _merge_winner(members).rule_id
        merged.group_id = None
        merged.related_finding_ids = []
        # History/lifecycle fields belong to apply_scan (Stage 6 owns
        # the canonical migration): the merged finding starts from
        # clean defaults, never from one member's stale values, so the
        # merge result does not depend on which member was members[0].
        merged.disposition_conflict = []
        merged.member_coverage = {}
        merged.possible_previous_id = None
        merged.disposition_unrecoverable = False
        merged.reappeared_despite_manual_resolution = False
        # Union invariant (§4.4/§9): every member rule id in the
        # union, every member id in merged_from (including the winner).
        assert len(merged.contributing_rule_ids) == len(member_rule_ids), (
            f"canonical_merge union invariant violated for {canonical_id}: "
            f"contributing_rule_ids {merged.contributing_rule_ids} != "
            f"member rule_ids {sorted(member_rule_ids)}")
        assert {e["id"] for e in merged.merged_from} == member_ids, (
            f"canonical_merge union invariant violated for {canonical_id}: "
            "not every member id is in merged_from")
        first_member_ids.add(members[0].id)
        for m in members:
            member_to_merged[m.id] = merged

    out: list[Finding] = []
    for f in findings:
        merged = member_to_merged.get(f.id)
        if merged is not None:
            if f.id in first_member_ids:
                out.append(merged)
            continue
        out.append(f)

    groups: list[FindingGroup] = []
    # RLS groups (§4.3, PD-2b): ("rls", table, migration_file) — members
    # stay separate findings; a group is created only when >=2 findings
    # share the group key. Group key uses the migration file's basename,
    # matching the §4.3 example ("rls:notes:001_init.sql").
    rls_by_key: dict[str, list[Finding]] = {}
    rls_order: list[str] = []
    for f in out:
        if f.rule_id in RLS_RULE_IDS:
            table = _rls_table(f)
            if table is None:
                continue
            gkey = f"rls:{table}:{f.asset.rsplit('/', 1)[-1]}"
            if gkey not in rls_by_key:
                rls_by_key[gkey] = []
                rls_order.append(gkey)
            rls_by_key[gkey].append(f)
    for gkey in rls_order:
        members = rls_by_key[gkey]
        if len(members) < 2:
            continue
        table = gkey.split(":")[1]
        gid = _group_id(gkey)
        member_ids = sorted(m.id for m in members)
        groups.append(FindingGroup(
            id=gid, kind="rls-table", key=gkey,
            title=f"Row Level Security not enforced on table {table}",
            member_ids=member_ids,
            member_rule_ids=sorted({m.rule_id for m in members})))
        for m in members:
            m.group_id = gid
            m.related_finding_ids = [mid for mid in member_ids if mid != m.id]
    # Unresolved-secret groups (§4.10): ("secret-unresolved", key_name,
    # file) — grouped as related, never merged; only when >=2 share it.
    unresolved_by_key: dict[str, list[Finding]] = {}
    unresolved_order: list[str] = []
    for f in out:
        if f.canonical_id is None and f.credential_token is None and f.key_name:
            gkey = f"secret-unresolved:{f.key_name}:{f.asset}"
            if gkey not in unresolved_by_key:
                unresolved_by_key[gkey] = []
                unresolved_order.append(gkey)
            unresolved_by_key[gkey].append(f)
    for gkey in unresolved_order:
        members = unresolved_by_key[gkey]
        if len(members) < 2:
            continue
        _, key_name, asset = gkey.split(":", 2)
        gid = _group_id(gkey)
        member_ids = sorted(m.id for m in members)
        groups.append(FindingGroup(
            id=gid, kind="secret-unresolved", key=gkey,
            title=f"Unresolved secret identity for {key_name} in {asset}",
            member_ids=member_ids,
            member_rule_ids=sorted({m.rule_id for m in members})))
        for m in members:
            m.group_id = gid
            m.related_finding_ids = [mid for mid in member_ids if mid != m.id]
    return out, groups


def _canonical_index(source_scanner: str) -> int:
    """Position in canonical scanner order; unknown scanners sort last."""
    try:
        return CANONICAL_SCANNER_ORDER.index(source_scanner)
    except ValueError:
        return len(CANONICAL_SCANNER_ORDER)


def _merge_winner(members: list[Finding]) -> Finding:
    """The max-severity member; ties go to the member earliest in
    canonical scanner order, then the smallest rule_id (deterministic,
    independent of input order)."""
    return min(members, key=lambda m: (SEVERITY_ORDER[m.severity.value],
                                       _canonical_index(m.source_scanner),
                                       m.rule_id, m.source_scanner))


def _longest_member_value(members: list[Finding], attr: str) -> str:
    """Longest value of `attr` across members; ties go to the member
    earliest in canonical scanner order (members are scanned in that
    order and only a strictly longer value replaces the best)."""
    ordered = sorted(members, key=lambda m: (_canonical_index(m.source_scanner),
                                             m.rule_id, m.source_scanner))
    best = ""
    for m in ordered:
        value = getattr(m, attr) or ""
        if len(value) > len(best):
            best = value
    return best


_SEMVER_RE = re.compile(r"^v?\d+(\.\d+)*([-+][0-9A-Za-z.-]+)?$")


def _semver_key(version: str) -> tuple[int, ...]:
    core = version[1:] if version.startswith("v") else version
    core = core.split("-")[0].split("+")[0]
    return tuple(int(p) for p in core.split(".") if p != "")


def _highest_version(versions: list[str]) -> str | None:
    """Display `fixed_version` (§4.4): the highest version by semver
    comparison when every value parses as semver; otherwise the first
    value in sorted order. All values are still listed in
    `fixed_versions` either way — the display choice never drops one."""
    if not versions:
        return None
    if all(_SEMVER_RE.match(v) for v in versions):
        return max(sorted(versions), key=_semver_key)
    return sorted(versions)[0]


def _merged_from_entry(m: Finding) -> dict:
    """One merged_from entry per member (§4.6): the member's identity
    plus every field whose losing value must stay recoverable."""
    return {
        "id": m.id, "rule_id": m.rule_id, "source_scanner": m.source_scanner,
        "asset": m.asset, "title": m.title, "description": m.description,
        "severity": m.severity.value, "cwe": m.cwe, "cve": m.cve,
        "package": m.package, "installed_version": m.installed_version,
        "fixed_version": m.fixed_version, "cvss_score": m.cvss_score,
        "cvss_source": m.cvss_source, "category": m.category,
        "cvss_vector": m.cvss_vector, "cvss_version": m.cvss_version,
        "nvd_score": m.nvd_score,
        "owasp": m.owasp, "impact": m.impact, "remediation": m.remediation,
        "provenance": m.provenance.value, "status": m.status,
        "disposition": m.disposition, "lifecycle": m.lifecycle,
    }


# CVSS display authority (§4.4): nvd > ghsa > osv. Applies to a member's
# (cvss_score, cvss_source) pair only — a member's separate `nvd_score`
# field is NOT a display candidate (severity follows the GHSA score).
_CVSS_AUTHORITY = {"nvd": 0, "ghsa": 1, "osv": 2}


def _merge_group(members: list[Finding]) -> Finding:
    """Merge one id-group per the §4.4 (PD-4) union rules. `members[0]`
    is reused as the survivor object, but every merged field is
    recomputed from the full member list, so the result does not depend
    on input order (the old first-wins merge did). Single-valued fields
    not listed in §4.4 (`asset`, `source_scanner`, `canonical_rule`,
    `key_name`, `credential_token`) follow the winner / canonical-first
    member; in production all members of an L1 merge share the asset
    and the credential token by construction."""
    survivor = members[0]
    ordered = sorted(members, key=lambda m: (_canonical_index(m.source_scanner),
                                             m.rule_id, m.source_scanner))
    winner = _merge_winner(members)
    # Snapshot merged_from BEFORE mutating the survivor: the entries must
    # record each member's ORIGINAL values, and the survivor is one of
    # the members — building them after the assignments below would
    # record the merged values for the survivor instead.
    merged_from_entries = [_merged_from_entry(m) for m in ordered]
    sources = sorted({s for m in members for s in (m.sources or [m.source_scanner])})
    # Evidence: COMPLETE union, no storage cap (PD-12, Q7 MODIFIED):
    # deduped by (file, line, scanner_rule_id), ordered by
    # (file, line, scanner_rule_id). A None line sorts first (-1).
    by_key: dict[tuple, Evidence] = {}
    for m in ordered:
        for e in m.evidence:
            by_key.setdefault((e.file, e.line, e.scanner_rule_id), e)
    evidence = sorted(by_key.values(),
                      key=lambda e: (e.file, e.line if e.line is not None else -1,
                                     e.scanner_rule_id))
    # Severity: max wins; per-scanner severities recorded, disagreement
    # is any difference across members (not just across the per-scanner
    # dict, which collapses same-scanner members).
    severities_by_source: dict[str, str] = {}
    for m in members:
        current = severities_by_source.get(m.source_scanner)
        if current is None or SEVERITY_ORDER[m.severity.value] < SEVERITY_ORDER[current]:
            severities_by_source[m.source_scanner] = m.severity.value
    severity_disagreement = len({m.severity.value for m in members}) > 1
    # CVSS: per-source scores kept; display is the score from the
    # highest-authority source that has one.
    cvss_by_source: dict[str, float] = {}
    for m in members:
        if m.cvss_score is not None:
            previous = cvss_by_source.get(m.source_scanner)
            cvss_by_source[m.source_scanner] = (
                m.cvss_score if previous is None else max(previous, m.cvss_score))
    scored = [m for m in ordered if m.cvss_score is not None]
    if scored:
        best_cvss = min(scored, key=lambda m: (
            _CVSS_AUTHORITY.get((m.cvss_source or "").lower(), 3),
            _canonical_index(m.source_scanner)))
        display_cvss, display_cvss_source = best_cvss.cvss_score, best_cvss.cvss_source
        display_cvss_vector, display_cvss_version = (
            best_cvss.cvss_vector, best_cvss.cvss_version)
    else:
        display_cvss, display_cvss_source = None, None
        # No numeric display score, but a member may still carry a
        # vector-only CVSS record (OSV): keep the first member's vector
        # so the provenance is not lost when there is no score.
        vectored = [m for m in ordered if m.cvss_vector]
        display_cvss_vector = vectored[0].cvss_vector if vectored else None
        display_cvss_version = vectored[0].cvss_version if vectored else None
    # Phase 7: per-authority CVSS provenance is a union (max score per
    # authority; ties keep the canonical-order-first member's entry),
    # and disagreement is computed over EVERY recorded numeric score
    # (display scores, NVD scores, per-authority scores) — never
    # silently discarded when scanners disagree.
    cvss_by_authority: dict[str, dict] = {}
    for m in ordered:
        for auth, entry in (m.cvss_by_authority or {}).items():
            if not isinstance(entry, dict):
                continue
            prev = cvss_by_authority.get(auth)
            prev_score = (prev or {}).get("score")
            new_score = entry.get("score")
            if prev is None or (new_score is not None and (
                    prev_score is None or new_score > prev_score)):
                cvss_by_authority[auth] = dict(entry)
    _all_scores: list[float | None] = []
    for m in members:
        _all_scores += [m.cvss_score, m.nvd_score]
        for entry in (m.cvss_by_authority or {}).values():
            if isinstance(entry, dict):
                _all_scores.append(entry.get("score"))
    _cvss_dis, _cvss_amt = cvss_disagreement_for(_all_scores)
    fixed_versions = sorted({m.fixed_version for m in members if m.fixed_version})
    remediations = sorted({m.remediation for m in members if m.remediation})
    cwes = sorted({c for m in members for c in (list(m.cwes) + ([m.cwe] if m.cwe else [])) if c})
    cve_aliases = sorted({a for m in members for a in (m.cve_aliases or []) if a}
                         | ({winner.cve} if winner.cve else set()))
    survivor.sources = sources
    survivor.contributing_rule_ids = sorted({m.rule_id for m in members})
    survivor.evidence = evidence
    survivor.title = _longest_member_value(members, "title")
    survivor.description = _longest_member_value(members, "description")
    survivor.severity = winner.severity
    survivor.severities_by_source = severities_by_source
    survivor.severity_disagreement = severity_disagreement
    survivor.cvss_by_source = cvss_by_source
    survivor.cvss_score = display_cvss
    survivor.cvss_source = display_cvss_source
    survivor.cvss_vector = display_cvss_vector
    survivor.cvss_version = display_cvss_version
    survivor.cvss_by_authority = cvss_by_authority
    survivor.cvss_disagreement = _cvss_dis
    survivor.cvss_disagreement_amount = _cvss_amt
    survivor.cve_aliases = cve_aliases
    survivor.nvd_score = winner.nvd_score
    survivor.fixed_versions = fixed_versions
    survivor.fixed_version = _highest_version(fixed_versions)
    survivor.remediations = remediations
    survivor.remediation = _longest_member_value(members, "remediation")
    survivor.cwes = cwes
    survivor.cwe = winner.cwe
    survivor.cve = winner.cve
    survivor.package = winner.package
    survivor.installed_version = winner.installed_version
    survivor.asset = winner.asset
    survivor.source_scanner = ordered[0].source_scanner
    survivor.canonical_rule = winner.canonical_rule
    survivor.key_name = winner.key_name
    survivor.credential_token = winner.credential_token
    survivor.confidence = (Confidence.corroborated if len(sources) >= 2
                           else Confidence.single_source)
    survivor.first_seen = min(m.first_seen for m in members)
    survivor.last_seen = max(m.last_seen for m in members)
    survivor.category = winner.category
    survivor.owasp = winner.owasp
    survivor.impact = winner.impact
    survivor.provenance = winner.provenance
    survivor.lifecycle = winner.lifecycle
    survivor.merged_from = merged_from_entries
    # PD-8: disposition is canonical; status is the synced alias.
    survivor.disposition = winner.disposition
    survivor.status = winner.disposition
    # Phase 6 (Stage 8): remediation state follows the winner, exactly
    # like disposition — a merged canonical carries one state, the
    # winner's, never a member's stale value. (apply_scan overlays the
    # stored canonical state afterwards anyway; this keeps the merge
    # itself consistent in isolation.)
    survivor.remediation_state = winner.remediation_state
    survivor.remediation_state_updated_at = winner.remediation_state_updated_at
    # Phase 6: remediation is computed post-merge on the canonical
    # finding, never inherited from one member — a member's remediation
    # would describe the member's evidence, not the merged union.
    survivor.remediation_detail = None
    # Phase 7: same rule for risk — a member's risk describes the
    # member, not the merged union. Risk is computed post-merge by
    # RiskEngine; a stale member value must never survive the merge.
    survivor.risk = None
    # Union invariant (§4.4): no information lost — every member's
    # rule_id is in the union, and every member is represented in
    # merged_from. Members of one L1 merge share a single fingerprint
    # id, so "every member id in merged_from" is enforced as one entry
    # per member, each carrying that member's id.
    assert survivor.contributing_rule_ids == sorted({m.rule_id for m in members}), (
        f"dedupe union invariant violated for {survivor.id}: "
        f"contributing_rule_ids {survivor.contributing_rule_ids} != "
        f"member rule_ids {sorted({m.rule_id for m in members})}")
    assert len(survivor.merged_from) == len(members), (
        f"dedupe union invariant violated for {survivor.id}: "
        f"{len(survivor.merged_from)} merged_from entries for {len(members)} members")
    assert {e["id"] for e in survivor.merged_from} == {m.id for m in members}, (
        f"dedupe union invariant violated for {survivor.id}: "
        "not every member id is in merged_from")
    return survivor


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Merge findings with the same id per the §4.4 (PD-4) union rules —
    NOT first-wins (the pre-Stage-4 behaviour). For each id-group:
    sources / contributing_rule_ids / evidence / fixed_versions /
    remediations / cwes are unions; title/description/remediation display
    the longest member value; severity is the max (never lowered) with
    `severities_by_source` + `severity_disagreement` recorded; CVSS
    display follows the nvd > ghsa > osv authority order with
    `cvss_by_source` kept; cwe/cve/package/installed_version and
    category/owasp/impact/provenance/status/lifecycle/disposition come
    from the max-severity member, losers preserved in `merged_from`
    (one entry per member); confidence is `corroborated` iff ≥2 distinct
    scanners contributed; first_seen is the min, last_seen the max.

    Output order is first-appearance order of ids. Input order no longer
    affects merged values (the old docstring's canonical-order warning
    applied to first-wins only); callers still feed findings in
    canonical scanner order so the survivor object is deterministic.
    `fingerprint()` is unchanged."""
    groups: dict[str, list[Finding]] = {}
    order: list[str] = []
    triples: dict[str, tuple] = {}
    for f in findings:
        if f.id not in groups:
            groups[f.id] = []
            order.append(f.id)
        # Collision guard: an L1 merge shares one fingerprint id by
        # construction (same rule_id, asset, line). Two DISTINCT triples
        # sharing an id means a 16-hex fingerprint collision — or a
        # caller forcing ids together (as the T-2 test does). Log it;
        # the merge still proceeds, because the id IS the identity.
        triple = (f.rule_id, f.asset, f.evidence[0].line if f.evidence else None)
        if f.id in triples and triples[f.id] != triple:
            logger.warning(
                "dedupe: distinct (rule_id, asset, line) triples share finding "
                "id %s (%r vs %r) — possible fingerprint collision; merging "
                "anyway because the id is the identity.",
                f.id, triples[f.id], triple)
        else:
            triples.setdefault(f.id, triple)
        groups[f.id].append(f)
    out: list[Finding] = []
    for fid in order:
        members = groups[fid]
        if len(members) == 1:
            # Unmerged findings get sources == [source_scanner].
            f = members[0]
            f.sources = list(f.sources) if f.sources else [f.source_scanner]
            # PD-8: disposition canonical, status synced.
            f.status = f.disposition
            # Phase 7: recompute the CVSS disagreement from the
            # finding's own scores. Findings loaded from a v2 cache
            # entry (or an old assessment) predate the structured
            # flag, so a stored False would otherwise hide a real
            # GHSA-vs-NVD spread; the flag is a pure function of the
            # scores, so recomputing it is exact, not a guess. Risk
            # is left untouched here — it is computed post-merge.
            _scores = [f.cvss_score, f.nvd_score] + [
                (e or {}).get("score") for e in
                (f.cvss_by_authority or {}).values()
                if isinstance(e, dict)]
            f.cvss_disagreement, f.cvss_disagreement_amount = \
                cvss_disagreement_for(_scores)
            out.append(f)
        else:
            out.append(_merge_group(members))
    return out


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity.value], f.title))

