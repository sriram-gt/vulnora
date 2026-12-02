"""Local structured storage: <project>/.vulnora/assessments/<id>.json

No cloud, no Postgres in the prototype. The JSON shape is the contract that
the FastAPI server reads and that maps to Postgres later.
"""
from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .discovery import Discovery
from .normalize import Finding, FindingGroup
from .privacy import redact_finding_dict


class VulnoraDirError(ValueError):
    """<project>/.vulnora is unsafe to use (Phase 9 H3).

    Raised by :func:`vulnora_dir` when .vulnora is a symlink, is not a
    directory, or resolves outside the project. Callers that must never
    fail (identity-key loading) degrade to an ephemeral key instead of
    letting this propagate; writers let it propagate — fail closed.
    """


def vulnora_dir(project: Path) -> Path:
    """Return the validated <project>/.vulnora directory (resolved).

    Fail-closed (Phase 9 H3): every scan output — assessments,
    history.json, state.json, identity.key, cache — lives under
    .vulnora, so a symlinked .vulnora redirects ALL of it outside the
    project. This is the single guard every writer calls before
    creating or writing anything there:
    - .vulnora is a symlink (to anywhere) -> error. A symlink to a
      directory INSIDE the project is rejected too: the resolved
      location must be the project itself (<project>/.vulnora), not
      merely inside it — an inside-project target is still a
      redirection (the target can later be moved, renamed, or itself
      symlinked elsewhere, silently moving the outputs), and the only
      layout the rest of the code may assume is the literal one.
    - .vulnora exists but is not a directory -> error.
    - .vulnora resolves anywhere other than <resolved project>/.vulnora
      -> error (backstop for any other redirection).
    A missing .vulnora is fine (the caller creates it as a real
    directory). Does NOT create anything: callers mkdir after
    validating. Raises VulnoraDirError on violation.
    """
    root = Path(project).resolve()
    vdir = Path(project) / ".vulnora"
    if vdir.is_symlink():
        try:
            target = os.readlink(vdir)
        except OSError:
            target = "?"
        raise VulnoraDirError(
            f"refusing to use {vdir}: .vulnora is a symlink to {target}; "
            f"scan outputs must live in the project's own .vulnora "
            f"directory, not through a symlink")
    if vdir.exists() and not vdir.is_dir():
        raise VulnoraDirError(
            f"refusing to use {vdir}: .vulnora exists and is not a directory")
    expected = root / ".vulnora"
    if vdir.resolve() != expected:
        raise VulnoraDirError(
            f"refusing to use {vdir}: it resolves to {vdir.resolve()}, "
            f"outside the project (expected {expected})")
    return expected


def assessment_dir(project: Path) -> Path:
    # Phase 9 H3: never write (or read back) assessments through a
    # symlinked .vulnora — validate before creating anything.
    d = vulnora_dir(project) / "assessments"
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_assessment(project: Path, discovery: Discovery, findings: list[Finding],
                    scanner_status: dict[str, str], target: str,
                    scanner_details: dict[str, dict] | None = None,
                    incomplete_scanners: list[str] | None = None,
                    cache_summary: dict | None = None,
                    aid: str | None = None,
                    project_id: str | None = None,
                    assessment_type: str = "repository",
                    previous_assessment_id: str | None = None,
                    scan_mode: str = "full",
                    change_summary: dict | None = None,
                    lifecycle_summary: dict | None = None,
                    resolved: list[Finding] | None = None,
                    finding_groups: list[FindingGroup] | None = None,
                    history_recovery: dict | None = None) -> dict:
    aid = aid or uuid.uuid4().hex[:12]
    now = datetime.now(timezone.utc).isoformat()
    # Defence-in-depth: re-redact every finding before it is written,
    # so a scanner that returns a raw secret in a field the runners did
    # not expect cannot persist it. Idempotent.
    data = {
        "id": aid,
        "project": str(project.resolve()),
        "project_name": project.resolve().name,
        "target": target,
        "created_at": now,
        "discovery": discovery.to_dict(),
        "scanner_status": {k: redact_finding_dict(v) for k, v in scanner_status.items()},
        "findings": [redact_finding_dict(f.model_dump(mode="json")) for f in findings],
        "summary": {
            "total": len(findings),
            "by_severity": {s: sum(1 for f in findings if f.severity.value == s)
                            for s in ("critical", "high", "medium", "low", "info")},
            # Phase 5 Stage 4 (T-19): count by `sources` (the union), not
            # by the single `source_scanner` — a corroborated finding
            # counts under every scanner that contributed to it. Display
            # only: `total` is unchanged (the by_scanner values may now
            # sum to more than `total`).
            "by_scanner": {s: sum(1 for f in findings
                                  if s in (f.sources or [f.source_scanner]))
                           for s in sorted({s for f in findings
                                           for s in (f.sources or [f.source_scanner])})},
            # Phase 7 (additive): count by risk band. Findings without
            # a risk assessment (pre-Phase-7 assessments, or a finding
            # the engine did not see) count under "unassessed", never
            # silently as low risk.
            "by_risk_band": {b: sum(1 for f in findings
                                    if (f.risk.band if f.risk else "unassessed") == b)
                             for b in ("critical", "high", "medium", "low",
                                       "minimal", "unassessed")},
        },
    }
    # Phase 2 (additive only — the scanner_status strings above are the
    # backward-compatible contract): structured per-scanner diagnostics,
    # and the list of scanners whose results are incomplete. A reader
    # that only understands scanner_status is unaffected.
    if scanner_details is not None:
        data["scanner_details"] = {k: redact_finding_dict(v)
                                   for k, v in scanner_details.items()}
    if incomplete_scanners is not None:
        data["incomplete_scanners"] = list(incomplete_scanners)
    # Phase 3 (additive): which scanners ran fresh and which were served
    # from the cache. A reader that does not understand it is unaffected.
    if cache_summary is not None:
        data["cache"] = cache_summary
    # Phase 4 (additive, §5.1/§14a): project identity, lifecycle and
    # recovery context. summary.total still counts observed findings
    # ONLY — the resolved array is separate and never counted.
    if project_id is not None:
        data["project_id"] = project_id
    data["assessment_type"] = assessment_type
    # Null on first scan / after backfill (§14a) — always written, so a
    # reader can distinguish "first scan" from "field absent".
    data["previous_assessment_id"] = previous_assessment_id
    data["scan_mode"] = scan_mode
    if change_summary is not None:
        data["change_summary"] = change_summary
    if lifecycle_summary is not None:
        data["lifecycle_summary"] = lifecycle_summary
    if resolved is not None:
        data["resolved"] = [redact_finding_dict(f.model_dump(mode="json"))
                            for f in resolved]
    # Phase 5 Stage 5 (PD-2b, §4.3/§4.6): finding groups (RLS,
    # unresolved secrets) — always written, default empty so old
    # readers see []. Group keys carry no secret material by
    # construction (16-hex tokens, key names, table/file names), so no
    # redaction is applied to them.
    data["finding_groups"] = [
        g.model_dump(mode="json") if isinstance(g, FindingGroup) else g
        for g in (finding_groups or [])]
    if history_recovery is not None:
        data["history_recovery"] = history_recovery
    path = assessment_dir(project) / f"{aid}.json"
    path.write_text(json.dumps(data, indent=2))
    return data


def load_assessment(project: Path, aid: str) -> dict | None:
    # Validate the id and confine the path inside the assessments dir:
    # an aid containing "../" previously read arbitrary files.
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", aid or ""):
        return None
    p = (assessment_dir(project) / f"{aid}.json").resolve()
    if not p.is_relative_to(assessment_dir(project).resolve()):
        return None
    if not p.exists():
        return None
    data = json.loads(p.read_text())
    # Re-redact ONLY the payloads that can carry a secret (findings,
    # resolved, scanner_details, history_recovery). Whole-dict
    # redaction destroys long filesystem paths — the generic
    # high-entropy rule treats a long '/'-separated path as a token
    # whenever it contains a digit — and the 64-hex project_id, so a
    # `vulnora report` on such a project came out with both `project`
    # and `project_id` destroyed. Mirrors
    # server.db.redact_assessment_payload.
    out = dict(data)
    for key in ("findings", "resolved", "scanner_details", "history_recovery"):
        if key in data and data[key] is not None:
            out[key] = redact_finding_dict(data[key])
    return out


def list_assessments(project: Path) -> list[dict]:
    out = []
    d = project / ".vulnora" / "assessments"
    if not d.exists():
        return out
    # Newest first by modification time, not by filename: assessment ids
    # are random hex, so alphabetical order is not chronological.
    for p in sorted(d.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            out.append(json.loads(p.read_text()))
        except Exception:
            continue
    return out

