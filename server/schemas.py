"""API schemas — same Pydantic Finding model as the CLI, plus API envelopes."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from vulnora_cli.normalize import Finding  # noqa: F401  (re-exported)
from vulnora_cli.website.report import WebsiteAuditReport  # noqa: F401  (re-exported)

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
