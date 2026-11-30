"""Normalized finding schema (Pydantic v2) — maps cleanly to Postgres later.

Severity != confidence. Provenance is explicit:
  deterministic  — a deterministic scanner produced this (semgrep/trivy/osv/gitleaks)
  vulnora-check  — a Vulnora-owned deterministic check (regex/SQL parsing, no LLM)
  human-verified — set only by a human in the dashboard (prototype: never auto-set)
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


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
            cvss_score=None, cvss_source=None, nvd_score=None) -> "Finding":
        now = datetime.now(timezone.utc).isoformat()
        line = evidence[0].line if evidence else None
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
        )


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Merge findings with the same id, keeping earliest first_seen, latest last_seen,
    and union of evidence (max 5 excerpts). First finding wins on title/description.

    NOTE (Phase 1): input order is significant — the first finding for an id
    supplies the surviving title/description/CVSS. Callers running scanners
    in parallel MUST feed findings in canonical scanner order
    (scanners.CANONICAL_ORDER), never in completion order, or merged
    findings would vary run to run."""
    by_id: dict[str, Finding] = {}
    for f in findings:
        if f.id in by_id:
            existing = by_id[f.id]
            existing.first_seen = min(existing.first_seen, f.first_seen)
            existing.last_seen = max(existing.last_seen, f.last_seen)
            seen = {(e.file, e.line) for e in existing.evidence}
            for e in f.evidence:
                if (e.file, e.line) not in seen and len(existing.evidence) < 5:
                    existing.evidence.append(e)
            # corroborate if a second independent scanner agrees
            if existing.source_scanner != f.source_scanner:
                existing.confidence = Confidence.corroborated
            # Phase 4 (correction A): record every contributing scanner,
            # sorted for determinism — safe resolution (§14e) needs it.
            merged = sorted(set(existing.sources or [existing.source_scanner])
                            | set(f.sources or [f.source_scanner]))
            existing.sources = merged
        else:
            # Unmerged findings get sources == [source_scanner].
            f.sources = list(f.sources) if f.sources else [f.source_scanner]
            by_id[f.id] = f
    return list(by_id.values())


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity.value], f.title))

