import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import AssessmentDetail from "../pages/AssessmentDetail";
import type { Finding } from "../api";
import { stubFetch } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
});

function finding(id: string, severity: string): Finding {
  return {
    id, title: `Finding ${id}`, description: "d", category: "test",
    severity, confidence: "single-source", asset: "app/page.ts",
    source_scanner: "semgrep", rule_id: "RULE-1", evidence: [],
    impact: "i", remediation: "r", status: "open", provenance: "deterministic",
    first_seen: "2026-12-01T00:00:00+00:00", last_seen: "2026-12-01T00:00:00+00:00",
    risk: null,
  } as unknown as Finding;
}

/** A detail payload exactly as GET /api/assessments/{id} returns it:
 * the stored assessment JSON, which carries the total only inside
 * `summary` — there is no top-level `total`, even though the
 * AssessmentSummary type declares one. See api.ts. */
function detailWithoutTopLevelTotal() {
  return {
    id: "aabbccddeeff", project_name: "vuln", target: "/tmp/vuln",
    created_at: "2026-12-01T10:00:00+00:00",
    by_severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0 },
    by_risk_band: { critical: 1, high: 1, medium: 1, low: 0, minimal: 0, unassessed: 0 },
    scanner_status: { gitleaks: "ok" },
    scanner_details: {},
    discovery: {},
    summary: { total: 3, by_severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0 } },
    incomplete_scanners: [],
    findings: [finding("f1", "critical"), finding("f2", "high"), finding("f3", "medium")],
  };
}

function renderDetail(body: unknown) {
  stubFetch((url) => {
    if (url === "/api/assessments/aabbccddeeff") return { status: 200, body };
    return { status: 404, body: { error: "not found" } };
  });
  render(
    <MemoryRouter initialEntries={["/assessments/aabbccddeeff"]}>
      <Routes><Route path="/assessments/:id" element={<AssessmentDetail />} /></Routes>
    </MemoryRouter>,
  );
}

describe("AssessmentDetail total fallback (API detail/total mismatch)", () => {
  it("shows summary.total when the detail response has no top-level total", async () => {
    renderDetail(detailWithoutTopLevelTotal());
    // Header description reads "{total} findings"; the posture stat
    // shows the same number. Neither may render blank or NaN.
    expect(await screen.findByText(/3 findings/)).toBeInTheDocument();
    expect(screen.queryByText(/NaN/)).not.toBeInTheDocument();
  });

  it("falls back to the findings array when neither total nor summary is present", async () => {
    const body = detailWithoutTopLevelTotal();
    // @ts-expect-error — deliberately modelling the shape the server
    // returns for very old assessments (no summary object at all).
    delete body.summary;
    renderDetail(body);
    expect(await screen.findByText(/3 findings/)).toBeInTheDocument();
    expect(screen.queryByText(/NaN/)).not.toBeInTheDocument();
  });
});
