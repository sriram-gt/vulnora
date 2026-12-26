"""API schemas — same Pydantic Finding model as the CLI, plus API envelopes."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Literal

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from vulnora_cli.normalize import Finding  # noqa: F401  (re-exported)

from pydantic import BaseModel


class ScanRequest(BaseModel):
    path: str  # local path on the machine running the server (prototype: local only)


class AssessmentSummary(BaseModel):
    id: str
    project_name: str
    target: str
    created_at: str
    total: int
    by_severity: dict[str, int]
    scanner_status: dict[str, str]



# Projection, not a storage schema: only these fields may leave the local API.
# In particular the transport observation (body/headers/cookies) is NOT a report.
class WebsiteFinding(BaseModel):
    rule_id: str
    title: str
    severity: str
    evidence: str
    remediation: str
    confidence: str


class WebsiteCoverage(BaseModel):
    check: str
    status: str
    detail: str


class WebsiteAuditReport(BaseModel):
    target: str  # normalized origin, never the submitted URL path
    mode: Literal["passive-website"]
    status: Literal["complete", "partial", "failed"]
    checked_at: str
    http_status: int | None
    findings: list[WebsiteFinding]
    coverage: list[WebsiteCoverage]
    limitations: list[str]
