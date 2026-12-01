"""Vulnora Risk Engine (Phase 7) — deterministic, evidence-bound risk
assessment for canonical findings.

Risk is computed POST-merge (after the L1 dedupe + L2 canonical pass),
like Phase 6 remediation, and BEFORE history.apply_scan — so the
history record can store the assessment and resolved findings can
carry it back (see history._finding_from_record). Risk is NEVER
cached: the Phase 3 cache stores per-scanner L1 findings only, and
risk is a property of the merged canonical finding, so warm and
--no-cache scans compute it from the same inputs and agree (the only
difference is the computed_at timestamp, which tests normalise away,
exactly like Phase 6's verified_at).

What risk is NOT:
  - Not severity. `Finding.severity` stays the vulnerability's
    severity (GHSA/CVSS where available) and is never changed by this
    module. Risk is a separate, additive field (`Finding.risk`).
  - Not exploitability. Nothing here claims a finding is exploitable
    or safe. "Not applicable in this scanned configuration" is a
    statement about a documented precondition, not a proof of safety.
  - Not AI. No LLM, no provider, no model call anywhere in this
    module. Every value is derived from scanner output, local file
    checks, or a curated human-verified verdict (see
    KNOWN_CONFIG_VERDICTS) whose provenance is recorded on the
    assessment itself.
  - Not a probability. Confidence stays categorical (verified /
    corroborated / single-source / hypothesis) and is never rendered
    as a percentage or a calibrated probability.

Model (risk-model-v1) — additive, documented, every factor visible:

    score = clamp(SEVERITY_BASE[severity]
                  + APPLICABILITY_ADJ[applicability]
                  + REACHABILITY_ADJ[reachability]
                  + CONFIDENCE_ADJ[confidence]
                  + EXPOSURE_ADJ[exposure], 0, 100)

  SEVERITY_BASE: critical 100, high 75, medium 50, low 25, info 5.
  APPLICABILITY_ADJ: applicable 0, unknown -5, not_applicable_in_config -40.
  REACHABILITY_ADJ: proven 0, unproven -10, unreachable -50.
  CONFIDENCE_ADJ: verified 0, corroborated 0, single-source -5,
    hypothesis -15.
  EXPOSURE_ADJ: high +10, medium +5, low 0, unknown 0.

  Bands: score >= 75 critical, >= 50 high, >= 25 medium, >= 10 low,
  otherwise minimal. A critical-severity finding whose precondition
  is not met in this configuration therefore lands at high, not
  critical — the severity is still shown as critical next to it.

Unknown handling (conservative by design, and tested):
  - Unknown applicability costs only -5: an unknown is treated as
    "assume it applies until evidence says otherwise", never as safe.
  - Unknown reachability costs -10, never -50: only evidence-backed
    unreachability earns the -50 adjustment, and this engine NEVER
    assigns unreachable today — no call-graph or runtime evidence
    source exists that could justify it (see _assess_reachability).
  - Unknown exposure adds 0: absence of exposure evidence is not
    evidence of low exposure.
  - A partial scan (any requested scanner failed / timed out /
    unavailable) never resolves a finding, never marks anything safe,
    and never changes severity, applicability, reachability or
    exposure. The one factor it can move is confidence: corroboration
    the failed scanner never provided cannot be observed, so a finding
    that would have been corroborated is scored single-source instead
    — a drop bounded to 5 points, always disclosed via
    coverage_limited=True, the limitation, and contributions. (D6,
    decided 2026-12-01: the earlier guarantee "a partial scan never
    lowers risk" was false end-to-end and is narrowed here to what the
    engine actually holds.) Missing findings are never proof of safety.

Every adjustment is recorded in `contributions` (factor -> points),
so a reader can reproduce the score by hand from the stored fields.
Identical inputs produce identical scores (the only non-deterministic
field is the computed_at timestamp).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional

from pydantic import BaseModel, Field

if TYPE_CHECKING:  # pragma: no cover - typing only, no runtime cycle
    from .discovery import Discovery
    from .normalize import Finding

RISK_MODEL_VERSION = "risk-model-v1"

# --- Enumerations (plain strings; the Finding model stores them as such) ---

APPLICABILITY_VALUES = ("applicable", "not_applicable_in_config", "unknown")
REACHABILITY_VALUES = ("proven", "unproven", "unreachable")
EXPOSURE_LEVELS = ("high", "medium", "low", "unknown")

SEVERITY_BASE = {"critical": 100.0, "high": 75.0, "medium": 50.0,
                 "low": 25.0, "info": 5.0}
APPLICABILITY_ADJ = {"applicable": 0.0, "not_applicable_in_config": -40.0,
                     "unknown": -5.0}
REACHABILITY_ADJ = {"proven": 0.0, "unproven": -10.0, "unreachable": -50.0}
CONFIDENCE_ADJ = {"verified": 0.0, "corroborated": 0.0,
                  "single-source": -5.0, "hypothesis": -15.0}
EXPOSURE_ADJ = {"high": 10.0, "medium": 5.0, "low": 0.0, "unknown": 0.0}

# Band lower bounds (inclusive), highest first.
RISK_BANDS: tuple[tuple[str, float], ...] = (
    ("critical", 75.0), ("high", 50.0), ("medium", 25.0), ("low", 10.0),
    ("minimal", 0.0),
)

# A CVSS disagreement is structured when the spread across recorded
# source scores reaches a full point (the threshold VALIDATION.md used).
CVSS_DISAGREEMENT_THRESHOLD = 1.0


def band_for_score(score: float) -> str:
    """Deterministic band for a score. Raises ValueError outside 0-100."""
    if not isinstance(score, (int, float)) or isinstance(score, bool):
        raise ValueError(f"risk score must be a number, got {score!r}")
    if score < 0 or score > 100:
        raise ValueError(f"risk score {score!r} is outside 0-100")
    for band, lower in RISK_BANDS:
        if score >= lower:
            return band
    raise AssertionError("unreachable: minimal band covers 0")  # pragma: no cover


def cvss_disagreement_for(scores: list[float | None]) -> tuple[bool, Optional[float]]:
    """Structured CVSS disagreement from a list of per-source scores.

    Returns (disagrees, spread) where spread is max-min over the
    present scores, or None when fewer than two scores exist. A spread
    >= 1.0 is a disagreement — the same threshold VALIDATION.md §1/§3
    used for "differs by a full band". Missing scores are never
    invented: a single score can never disagree with itself."""
    present = [float(s) for s in scores if s is not None]
    if len(present) < 2:
        return False, None
    spread = round(max(present) - min(present), 2)
    return spread >= CVSS_DISAGREEMENT_THRESHOLD, spread


# --- Structured sub-models (all fields are short enums, short evidence
# codes, paths or numbers — nothing here matches a privacy.redaction
# pattern, and tests/test_risk*.py proves the round-trip through
# redact_finding_dict. Free-text explanations quote no URLs, tokens or
# 32+ char hashes by construction.) ---


class RiskApplicability(BaseModel):
    """Vulnerability applicability IN THIS SCANNED CONFIGURATION.

    Distinct from Remediation.applicability (a free-text fix rationale)
    — the name collision is deliberate to avoid: this model is always
    referenced as `risk.applicability`, never bare `applicability`.
    `status` is never `applicable` merely because a package exists,
    and never `not_applicable_in_config` without concrete evidence;
    missing or incomplete evidence is `unknown`."""
    status: str = "unknown"
    evidence: list[str] = Field(default_factory=list)  # short codes, e.g. "no-pages-dir"
    source: str = "unknown"  # scanner name, "vulnora-check", "human-verified", ...
    explanation: str = ""
    assessed_at: str = ""


class RiskReachability(BaseModel):
    """Whether the vulnerable code / credential is reachable in this
    application. `proven` requires positive evidence (a code reference,
    an unauthenticated endpoint, a config state). Dependency
    reachability stays `unproven` unless a call-graph / static-analysis
    check actually proves usage — installation is never proof, and a
    failed or incomplete analysis never produces `unreachable`."""
    status: str = "unproven"
    evidence: list[str] = Field(default_factory=list)
    method: str = "no-call-graph"  # e.g. "client-code-reference", "static-auth-check"
    source: str = "unknown"
    explanation: str = ""
    assessed_at: str = ""


class RiskConfidence(BaseModel):
    """Structured confidence: the finding's CATEGORICAL confidence
    (verified / corroborated / single-source / hypothesis) with the
    evidence behind it. No numeric scale, no percentage, no calibrated
    probability — a numeric confidence would imply a precision the
    evidence does not support. The engine never overwrites
    Finding.confidence; it only restates it with evidence."""
    level: str = "single-source"
    evidence: list[str] = Field(default_factory=list)  # contributing scanner names
    note: str = ""


class RiskExposure(BaseModel):
    """Exposure: how the finding could be reached by an attacker, from
    evidence already available. `unknown` when no exposure evidence
    exists — browser-visible is never equated with proven
    exploitability, and absence of exposure evidence never becomes
    low exposure."""
    level: str = "unknown"
    categories: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    explanation: str = ""


class RiskAssessment(BaseModel):
    """One deterministic risk assessment for one canonical finding."""
    model_version: str = RISK_MODEL_VERSION
    score: float = 0.0
    band: str = "minimal"
    severity: str = ""  # snapshot of Finding.severity at assessment time
    applicability: RiskApplicability = Field(default_factory=RiskApplicability)
    reachability: RiskReachability = Field(default_factory=RiskReachability)
    confidence: RiskConfidence = Field(default_factory=RiskConfidence)
    exposure: RiskExposure = Field(default_factory=RiskExposure)
    contributions: dict[str, float] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)
    explanation: str = ""
    coverage_limited: bool = False
    limitations: list[str] = Field(default_factory=list)
    computed_at: str = ""


# --- Curated human-verified config verdicts (VALIDATION.md migration) ---
#
# Each entry records a precondition from a human validation verdict
# (VALIDATION.md §2) that a LIVE local check can re-derive at scan
# time. The verdict is applied ONLY when the live evidence matches:
# the stored verdict never overrides what the current project looks
# like. When discovery is unavailable, or the live evidence does not
# match, the verdict is NOT applied — applicability stays `unknown`
# and the limitation says so. No evidence is invented: the `pages/`
# and hosting checks are re-run on the scanned tree by discovery,
# not copied from VALIDATION.md prose.
KNOWN_CONFIG_VERDICTS: dict[str, dict] = {
    "CVE-2026-75604": {
        "advisory": "GHSA-p293-qw3h-jr36",
        "precondition": ("Windows-hosted server AND both Pages Router and "
                         "App Router without Cache Components"),
        "source": "VALIDATION.md §2 (human-verified, 2026-11-29)",
        # Live evidence required for the not-applicable verdict: no
        # pages/ directory (so the Pages Router half of the
        # precondition cannot be met in this configuration).
        "requires_no_pages_dir": True,
    },
}

# Finding rule ids whose evidence is itself the applicability proof:
# the check fired on code present in this project.
_CODE_PRESENT_RULES = ("VULNORA-NEXTJS-001", "VULNORA-NEXTJS-002",
                       "VULNORA-NEXTJS-003", "VULNORA-SUPABASE-001",
                       "VULNORA-SUPABASE-002", "VULNORA-SUPABASE-003")

# RLS 002/003 are inert while RLS is off (VALIDATION.md §3 #12):
# a permissive policy on a table with RLS disabled grants nothing
# extra, so they must not be counted as live exposure.
_RLS_INERT_RULES = ("VULNORA-SUPABASE-002", "VULNORA-SUPABASE-003")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _finding_dict(finding: "Finding | dict") -> dict:
    """Accept a Finding or a plain dict (old assessment JSON). Invalid
    input raises ValueError — the engine never guesses at a malformed
    finding."""
    if isinstance(finding, dict):
        # Local import: normalize imports risk at runtime, so risk must
        # not import normalize at module level.
        from .normalize import Finding as _Finding
        try:
            return _Finding.model_validate(finding).model_dump(mode="json")
        except Exception as e:
            raise ValueError(f"invalid finding for risk assessment: {e}") from e
    if hasattr(finding, "model_dump"):
        return finding.model_dump(mode="json")
    raise ValueError(f"risk assessment needs a Finding or dict, got {type(finding).__name__}")


def _cve_id(f: dict) -> str:
    for key in ("cve", "rule_id"):
        value = f.get(key) or ""
        if isinstance(value, str) and value.startswith("CVE-"):
            return value
    for alias in f.get("cve_aliases") or []:
        if isinstance(alias, str) and alias.startswith("CVE-"):
            return alias
    return ""


def _is_browser_exposed_service_role(f: dict) -> bool:
    """True only when the finding evidences a PRIVILEGED service-role
    credential exposed to the browser — not merely any secret, and not
    merely any NEXTJS-003 finding.

    NEXTJS-003 fires for two different sub-checks (see
    checks_nextjs_supabase.py): a NEXT_PUBLIC_ secret defined in an
    .env file (the key may be any secret — API key, password, ... — not
    only service-role) and a service-role reference in client-side
    code. The old rule-id-only test therefore labelled a
    NEXT_PUBLIC_API_KEY finding a browser-exposed service-role
    credential (proven reachability + high exposure) with no
    service-role evidence at all. Each arm below is positive evidence
    of the privileged credential AND of browser exposure:

    - canonical_key "service-role:..." — the Phase 5 canonical class
      is browser-exposed by construction;
    - a rule id containing "service-role" — the Semgrep rule matches
      only the NEXT_PUBLIC_ form of the key;
    - key_name containing both SERVICE_ROLE and NEXT_PUBLIC_ — the
      NEXT_PUBLIC_ prefix embeds the value in the client bundle. A
      server-only SUPABASE_SERVICE_ROLE_KEY (no NEXT_PUBLIC_) does NOT
      qualify: presence in a server-only file is not browser exposure;
    - rule VULNORA-NEXTJS-003 on a non-env asset — the client-code
      sub-check, which matched `service_role` in client-side code.
      Env-file NEXTJS-003 findings are decided by key_name above.
    """
    if (f.get("canonical_key") or "").startswith("service-role:"):
        return True
    if "service-role" in (f.get("rule_id") or "").lower():
        return True
    key_name = (f.get("key_name") or "").upper()
    if "SERVICE_ROLE" in key_name and "NEXT_PUBLIC_" in key_name:
        return True
    if f.get("rule_id") == "VULNORA-NEXTJS-003":
        asset_base = (f.get("asset") or "").rsplit("/", 1)[-1]
        return not asset_base.startswith(".env")
    return False


def _evidence_files(f: dict) -> list[str]:
    return sorted({(e or {}).get("file") for e in (f.get("evidence") or [])
                   if isinstance(e, dict) and e.get("file")})


class RiskEngine:
    """Deterministic risk assessment. Stateless apart from the scan
    context (discovery + scanner results) supplied at construction."""

    def __init__(self, root=None, discovery: Optional["Discovery"] = None,
                 scanner_results: Optional[dict] = None):
        self.root = root
        self.discovery = discovery
        self.scanner_results = scanner_results or {}
        failed = sorted(
            name for name, r in self.scanner_results.items()
            if _result_incomplete(r))
        self.coverage_limited = bool(failed)
        self._failed_scanners = failed

    # -- public API ----------------------------------------------------

    def assess(self, finding: "Finding | dict") -> RiskAssessment:
        f = _finding_dict(finding)
        now = _now()
        severity = str(f.get("severity") or "info").lower()
        if severity not in SEVERITY_BASE:
            raise ValueError(f"unknown severity {severity!r} for risk assessment")
        confidence_level = str(f.get("confidence") or "")
        if confidence_level not in CONFIDENCE_ADJ:
            raise ValueError(
                f"unknown confidence {confidence_level!r} for risk assessment")
        applicability = self._assess_applicability(f, now)
        reachability = self._assess_reachability(f, now)
        confidence = self._assess_confidence(f)
        exposure = self._assess_exposure(f)
        contributions = {
            "severity": SEVERITY_BASE[severity],
            "applicability": APPLICABILITY_ADJ[applicability.status],
            "reachability": REACHABILITY_ADJ[reachability.status],
            "confidence": CONFIDENCE_ADJ[confidence_level],
            "exposure": EXPOSURE_ADJ[exposure.level],
        }
        score = round(max(0.0, min(100.0, sum(contributions.values()))), 1)
        band = band_for_score(score)
        limitations: list[str] = []
        if self.coverage_limited:
            limitations.append(
                "Partial scan: " + ", ".join(self._failed_scanners) +
                " did not complete; absence of findings from those "
                "scanners is not evidence of safety. Corroboration "
                "from the failed scanners is unavailable, so risk may "
                "be up to 5 points lower than on a full-coverage scan "
                "(a finding that would have been corroborated is "
                "scored single-source instead); severity, "
                "applicability, reachability and exposure are "
                "unaffected.")
        if applicability.status == "unknown":
            limitations.append(
                "Applicability unknown: incomplete evidence; the finding "
                "is treated as if it applies until evidence says otherwise.")
        if reachability.status == "unproven":
            limitations.append(
                "Reachability unproven: no call-graph or runtime evidence; "
                "this is not a claim that the vulnerable code is unreachable.")
        if f.get("cvss_disagreement"):
            limitations.append(
                "CVSS sources disagree (see cvss_by_authority); the "
                "displayed severity follows the highest-authority score.")
        explanation = (
            f"Severity {severity} ({SEVERITY_BASE[severity]:.0f} base). "
            f"Applicability {applicability.status} "
            f"({contributions['applicability']:+.0f}). Reachability "
            f"{reachability.status} ({contributions['reachability']:+.0f}). "
            f"Confidence {confidence_level} "
            f"({contributions['confidence']:+.0f}). Exposure "
            f"{exposure.level} ({contributions['exposure']:+.0f}). "
            f"Risk {score:.1f} ({band}). Severity is the vulnerability's "
            f"severity, not proof of exploitability in this application.")
        return RiskAssessment(
            model_version=RISK_MODEL_VERSION, score=score, band=band,
            severity=severity, applicability=applicability,
            reachability=reachability, confidence=confidence,
            exposure=exposure, contributions=contributions,
            evidence_refs=_evidence_files(f), explanation=explanation,
            coverage_limited=self.coverage_limited,
            limitations=limitations, computed_at=now)

    def attach_all(self, findings: list, only_missing: bool = False) -> list:
        """Attach a RiskAssessment to every finding in place. With
        only_missing=True (resolved findings rebuilt from history),
        a finding that already carries a risk keeps it — the stored
        assessment from when it was last observed is the record, and
        recomputing from the rebuilt (evidence-less) finding would
        only degrade it to unknowns."""
        for f in findings:
            if only_missing and getattr(f, "risk", None) is not None:
                continue
            f.risk = self.assess(f)
        return findings

    # -- factor assessments --------------------------------------------

    def _assess_applicability(self, f: dict, now: str) -> RiskApplicability:
        category = f.get("category") or ""
        rule_id = f.get("rule_id") or ""
        # 1. Curated config verdicts: applied ONLY on matching live
        # evidence (see KNOWN_CONFIG_VERDICTS). This is the Phase 7
        # migration of the VALIDATION.md CVE-2026-75604 verdict.
        cve = _cve_id(f)
        verdict = KNOWN_CONFIG_VERDICTS.get(cve)
        if verdict is not None:
            return self._applicability_for_known_verdict(f, verdict, now)
        # 2. Code findings: the check fired on code present in this
        # project, so the condition the finding describes is present.
        if rule_id in _CODE_PRESENT_RULES:
            return RiskApplicability(
                status="applicable",
                evidence=["check-fired-on-project-code"],
                source="vulnora-check",
                explanation=("The Vulnora check fired on code present in "
                             "this project, so the condition it describes "
                             "is present in this scanned configuration."),
                assessed_at=now)
        if category == "dependency":
            if f.get("installed_version"):
                return RiskApplicability(
                    status="applicable",
                    evidence=["installed-version-in-affected-range"],
                    source=",".join(sorted(f.get("sources") or
                                           [f.get("source_scanner") or "unknown"])),
                    explanation=("The installed version is in the affected "
                                 "range as reported by the scanner. This "
                                 "confirms the dependency vulnerability, "
                                 "not that the vulnerable code is called."),
                    assessed_at=now)
            return RiskApplicability(
                status="unknown", evidence=[],
                source="unknown",
                explanation=("No installed version was recorded, so the "
                             "affected-range condition cannot be confirmed."),
                assessed_at=now)
        if category == "secret":
            return RiskApplicability(
                status="applicable",
                evidence=["secret-value-detected-in-source"],
                source=",".join(sorted(f.get("sources") or
                                       [f.get("source_scanner") or "unknown"])),
                explanation=("A secret value was detected in scanned "
                             "source. Applicability here means the secret "
                             "is present in the repository; whether it is "
                             "live is unknowable by design (values are "
                             "HMAC'd away, never stored)."),
                assessed_at=now)
        if category == "sast":
            return RiskApplicability(
                status="applicable",
                evidence=["pattern-present-in-source"],
                source=f.get("source_scanner") or "unknown",
                explanation=("The reported code pattern is present in the "
                             "scanned source."),
                assessed_at=now)
        if not category:
            return RiskApplicability(
                status="unknown", evidence=[], source="unknown",
                explanation=("No category or evidence was recorded for "
                             "this finding (e.g. rebuilt from history), so "
                             "applicability cannot be determined."),
                assessed_at=now)
        # Any other category with evidence present: the reported
        # condition was observed; without a known precondition to test
        # against, that is applicable, not unknown.
        if f.get("evidence"):
            return RiskApplicability(
                status="applicable",
                evidence=["condition-observed-in-scan"],
                source=f.get("source_scanner") or "unknown",
                explanation=("The reported condition was observed in this "
                             "scan."),
                assessed_at=now)
        return RiskApplicability(
            status="unknown", evidence=[], source="unknown",
            explanation=("No evidence was recorded for this finding, so "
                         "applicability cannot be determined."),
            assessed_at=now)

    def _applicability_for_known_verdict(self, f: dict, verdict: dict,
                                         now: str) -> RiskApplicability:
        """CVE-2026-75604 (VALIDATION.md §2): the exploit needs a
        Windows-hosted server AND both Pages Router and App Router.
        Decision (documented in docs/RISK-MODEL.md §5): re-derive the
        `pages/` half live from discovery at scan time. The Windows
        half has no observable signal in scanned source, so it is
        recorded as absent-evidence, never as a proven fact.
        - discovery present and no pages/ dir: not_applicable_in_config.
        - discovery present and a pages/ dir exists: unknown (the
          Pages half may be met; hosting is still unknown).
        - no discovery: unknown, with the VALIDATION.md verdict cited
          as external human evidence, NOT applied as scanner evidence.
        The verdict is never silently applied from prose alone."""
        disc = self.discovery
        base_explanation = (
            "Human-verified verdict (VALIDATION.md §2): the exploit "
            "requires " + verdict["precondition"] + ". ")
        if disc is None:
            return RiskApplicability(
                status="unknown", evidence=[],
                source="human-verified-external",
                explanation=(base_explanation +
                             "No live project discovery was available at "
                             "risk-computation time, so the verdict was "
                             "NOT applied from prose alone; applicability "
                             "is unknown."),
                assessed_at=now)
        has_pages = bool(getattr(disc, "has_pages_dir", False))
        if has_pages:
            return RiskApplicability(
                status="unknown",
                evidence=["pages-dir-present"],
                source="vulnora-check+human-verified",
                explanation=(base_explanation +
                             "A pages/ directory exists in this project, "
                             "so the Pages Router half of the precondition "
                             "may be met; Windows hosting is not evidenced "
                             "in scanned source, so applicability is "
                             "unknown, not applicable."),
                assessed_at=now)
        # REVIEW FIX (Phase 7 review, D3): the old code unconditionally
        # recorded "app-router-only" evidence and claimed "the project
        # is App-Router-only" even when discovery said otherwise (a
        # non-Next.js project, or one with no app/ routes, has no
        # pages/ dir either). No-pages-dir alone defeats the Pages+App
        # conjunction, so the verdict stands — but the evidence list
        # and explanation now state only what discovery actually
        # found, adding "app-router-only" only when it is true.
        evidence = ["no-pages-dir", "no-windows-hosting-evidence"]
        explanation = (base_explanation +
                       "Live check at scan time: no pages/ directory "
                       "exists, so the Pages Router half of the "
                       "precondition is not met in this scanned "
                       "configuration; no evidence of Windows hosting "
                       "was found in scanned source. This verdict is "
                       "about this scanned configuration only.")
        if bool(getattr(disc, "app_router_only", False)):
            evidence.insert(1, "app-router-only")
            explanation = (base_explanation +
                           "Live check at scan time: no pages/ directory "
                           "exists and the project is App-Router-only, so "
                           "the Pages Router half of the precondition is "
                           "not met in this scanned configuration; no "
                           "evidence of Windows hosting was found in "
                           "scanned source. This verdict is about this "
                           "scanned configuration only.")
        return RiskApplicability(
            status="not_applicable_in_config",
            evidence=evidence,
            source="vulnora-check+human-verified",
            explanation=explanation,
            assessed_at=now)

    def _assess_reachability(self, f: dict, now: str) -> RiskReachability:
        category = f.get("category") or ""
        rule_id = f.get("rule_id") or ""
        if _is_browser_exposed_service_role(f):
            return RiskReachability(
                status="proven",
                evidence=["browser-exposed-credential"],
                method="client-code-reference",
                source="vulnora-check",
                explanation=("The privileged credential is referenced in "
                             "client-side code, so it is reachable from "
                             "the browser. This proves reachability of the "
                             "credential, not that it has been exploited."),
                assessed_at=now)
        if rule_id in ("VULNORA-NEXTJS-001", "VULNORA-NEXTJS-002"):
            return RiskReachability(
                status="proven",
                evidence=["unauthenticated-endpoint"],
                method="static-auth-check",
                source="vulnora-check",
                explanation=("The endpoint is callable without "
                             "authentication, as evidenced by the "
                             "check. This proves it is reachable without "
                             "auth, not that it is exploitable."),
                assessed_at=now)
        if rule_id == "VULNORA-SUPABASE-001":
            return RiskReachability(
                status="proven",
                evidence=["rls-disabled"],
                method="config-state",
                source="vulnora-check",
                explanation=("Row Level Security is disabled on the "
                             "table, so its rows are reachable by any "
                             "authenticated caller."),
                assessed_at=now)
        if rule_id in _RLS_INERT_RULES:
            return RiskReachability(
                status="unproven",
                evidence=["permissive-policy-inert-while-rls-off"],
                method="no-call-graph",
                source="vulnora-check",
                explanation=("The policy is permissive, but it is inert "
                             "while Row Level Security is disabled, so no "
                             "reachable path through this policy is "
                             "evidenced."),
                assessed_at=now)
        if category == "secret":
            # REVIEW FIX (Phase 7 review, D1): a secret merely present
            # in scanned source is NOT proven reachability. The old
            # branch returned proven here while its own explanation
            # admitted reachability "is not established" — a high
            # single-source secret scored 75.0 (critical) on presence
            # alone. Presence proves the value is in the repository,
            # not that an attacker can reach it, and credential
            # liveness is unknowable by design. Proven reachability
            # for a credential requires the browser-exposure evidence
            # in _is_browser_exposed_service_role (handled above).
            return RiskReachability(
                status="unproven",
                evidence=[],
                method="no-call-graph",
                source=",".join(sorted(f.get("sources") or
                                       [f.get("source_scanner") or "unknown"])),
                explanation=("The secret value is present in scanned "
                             "source, but presence in source does not "
                             "establish that the credential is reachable "
                             "by an attacker or live; liveness is "
                             "unknowable by design (values are HMAC'd "
                             "away, never stored)."),
                assessed_at=now)
        # Dependencies and SAST: no call-graph or runtime evidence
        # exists anywhere in the system, so reachability is unproven —
        # never proven from installation, never unreachable from a
        # missing search result. A failed analysis is recorded by the
        # caller as coverage_limited, and also lands here as unproven.
        if category == "dependency":
            return RiskReachability(
                status="unproven",
                evidence=[],
                method="no-call-graph",
                source="unknown",
                explanation=("No call-graph or runtime evidence exists, "
                             "so it is unproven whether this application "
                             "calls the vulnerable code. Installation "
                             "alone is not proof of use."),
                assessed_at=now)
        return RiskReachability(
            status="unproven",
            evidence=[],
            method="no-call-graph",
            source="unknown",
            explanation=("No call-graph or runtime evidence exists for "
                         "this finding, so reachability is unproven."),
            assessed_at=now)

    def _assess_confidence(self, f: dict) -> RiskConfidence:
        level = str(f.get("confidence") or "single-source")
        sources = sorted(f.get("sources") or
                         ([f.get("source_scanner")] if f.get("source_scanner") else []))
        notes = {
            "verified": ("Verified by deterministic retest or two "
                         "independent sources."),
            "corroborated": ("Corroborated: two or more independent "
                             "sources agree on this finding."),
            "single-source": ("Single source: reported by one scanner "
                             "only; not independently corroborated."),
            "hypothesis": ("Hypothesis: an AI-generated hypothesis, not "
                           "a scanner finding. Not used in this prototype."),
        }
        return RiskConfidence(level=level, evidence=sources,
                              note=notes.get(level, "Confidence not recorded."))

    def _assess_exposure(self, f: dict) -> RiskExposure:
        category = f.get("category") or ""
        rule_id = f.get("rule_id") or ""
        if _is_browser_exposed_service_role(f):
            return RiskExposure(
                level="high",
                categories=["browser-exposed-credential"],
                evidence=["browser-exposed-credential"],
                explanation=("A privileged service-role credential is "
                             "referenced in browser-side code, so it is "
                             "exposed to anyone who can load the page. "
                             "This is exposure, not proven exploitation."))
        if rule_id in ("VULNORA-NEXTJS-001", "VULNORA-NEXTJS-002"):
            return RiskExposure(
                level="high",
                categories=["unauthenticated-endpoint"],
                evidence=["unauthenticated-endpoint"],
                explanation=("The endpoint is callable without "
                             "authentication, so it is exposed to "
                             "unauthenticated callers."))
        if rule_id == "VULNORA-SUPABASE-001":
            return RiskExposure(
                level="high",
                categories=["rls-disabled"],
                evidence=["rls-disabled"],
                explanation=("Row Level Security is disabled, so table "
                             "rows are exposed to any authenticated user."))
        if rule_id in _RLS_INERT_RULES:
            return RiskExposure(
                level="low",
                categories=["permissive-policy-inert-while-rls-off"],
                evidence=["permissive-policy-inert-while-rls-off"],
                explanation=("The permissive policy is inert while Row "
                             "Level Security is disabled; it adds no live "
                             "exposure beyond the disabled-RLS finding "
                             "itself, and is not double-counted as such."))
        if category == "secret":
            return RiskExposure(
                level="medium",
                categories=["secret-in-source"],
                evidence=["secret-in-source"],
                explanation=("The secret is present in scanned source; "
                             "whether the file ships to clients is not "
                             "evidenced, so exposure is medium, not low."))
        if category == "dependency":
            return RiskExposure(
                level="unknown",
                categories=["dependency-reachability-unproven"],
                evidence=[],
                explanation=("No deployment, hosting or network metadata "
                             "exists, and dependency reachability is "
                             "unproven, so exposure is unknown — not low."))
        return RiskExposure(
            level="unknown",
            categories=["no-exposure-evidence"],
            evidence=[],
            explanation=("No exposure evidence is available for this "
                         "finding, so exposure is unknown — not low."))


def _result_incomplete(result) -> bool:
    """A scanner result counts as incomplete when its status is one of
    the Phase 2 incomplete statuses (mirrors
    scanners.INCOMPLETE_STATUSES — hardcoded here so risk.py does not
    import scanners.py, which would create a normalize <-> scanners
    import cycle through this module). Failed, timed-out, unavailable
    and malformed runs are all incomplete coverage — never proof of
    absence. `not_applicable` (e.g. OSV with no lockfile) is NOT
    incomplete: the scanner had nothing to scan. A result carrying no
    status at all cannot prove it ran, so it counts as incomplete."""
    status = getattr(result, "status", None)
    if status is None and isinstance(result, dict):
        status = result.get("status")
    if status is None:
        return True
    return status in ("unavailable", "timeout", "failed", "invalid_output")


_CVSS_VECTOR_RE = re.compile(r"^CVSS:(\d+\.\d+)/")


def parse_cvss_vector(vector: str | None) -> tuple[Optional[str], Optional[str]]:
    """Split a CVSS vector string into (version, vector). Returns
    (None, None) for a missing or malformed vector — a malformed
    vector is never silently repaired into a plausible one."""
    if not isinstance(vector, str) or not vector:
        return None, None
    m = _CVSS_VECTOR_RE.match(vector.strip())
    if not m:
        return None, None
    return m.group(1), vector.strip()


def cvss_detail_entry(score: float | None, vector: str | None,
                      authority: str) -> dict:
    """One per-authority CVSS provenance entry: score (None when the
    authority reported only a vector), version parsed from the vector
    (None when the vector is absent or malformed — never invented),
    the vector string itself, and the authority name."""
    version, clean_vector = parse_cvss_vector(vector)
    return {"score": score, "version": version, "vector": clean_vector,
            "authority": authority}
