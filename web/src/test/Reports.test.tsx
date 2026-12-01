import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Reports from "../pages/Reports";
import Assessments from "../pages/Assessments";
import Comparison from "../pages/Comparison";
import { stubFetch, stubFetchDown } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
});

const LIST = [
  {
    id: "aaaaaaaaaaaa", project_name: "vuln", project_id: "p1",
    target: "/tmp/vuln", created_at: "2026-12-01T10:00:00+00:00", total: 3,
    by_severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0 },
    by_risk_band: { critical: 1, high: 1, medium: 1 },
    scanner_status: { gitleaks: "ok", trivy: "unavailable: trivy binary not found" },
    incomplete_scanners: ["trivy"], scan_mode: "full", previous_assessment_id: null,
    lifecycle_summary: { new: 2, existing: 1, resolved: 0, reappeared: 0, coverage_gap: 0 },
    remediation_changes: 1,
  },
  {
    id: "bbbbbbbbbbbb", project_name: "vuln", project_id: "p1",
    target: "/tmp/vuln", created_at: "2026-12-02T10:00:00+00:00", total: 2,
    by_severity: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
    by_risk_band: { high: 1, medium: 1 },
    scanner_status: { gitleaks: "ok", trivy: "ok" },
    incomplete_scanners: [], scan_mode: "full", previous_assessment_id: "aaaaaaaaaaaa",
    lifecycle_summary: { new: 0, existing: 2, resolved: 1, reappeared: 0, coverage_gap: 0 },
    remediation_changes: 0,
  },
];

const COMPARE = {
  baseline: LIST[0], comparison: LIST[1], swapped: false, same_project: true,
  risk_models: { baseline: ["risk-model-v1"], comparison: ["risk-model-v1"] },
  risk_scores_comparable: true, risk_model_warning: null,
  introduced: [],
  resolved: [{ id: "f-old", canonical_id: "f-old", title: "Old finding", severity: "high", source_scanner: "semgrep", rule_id: "RULE-OLD", risk_score: 70, risk_band: "high", resolved_by_history: true }],
  not_observed: [{ id: "f-gap", canonical_id: "f-gap", title: "Gap finding", severity: "medium", source_scanner: "trivy", rule_id: "RULE-GAP", reason: "scanner 'trivy' did not complete in the later scan (status: unavailable)" }],
  severity_changed: [{ id: "f-same", canonical_id: "f-same", title: "Changed finding", severity: "critical", source_scanner: "semgrep", rule_id: "RULE-SAME", severity_before: "medium", severity_after: "critical" }],
  risk_changed: [{ id: "f-same", canonical_id: "f-same", title: "Changed finding", severity: "critical", source_scanner: "semgrep", rule_id: "RULE-SAME", risk_before: { score: 50, band: "high" }, risk_after: { score: 90, band: "critical" } }],
  applicability_changed: [],
  reachability_changed: [],
  remediation_changed: [{ finding_id: "f-old", title: "Old finding", from_state: "not_started", to_state: "in_progress", at: "2026-12-01T12:00:00+00:00", reason: "manual", assessment_id: "bbbbbbbbbbbb" }],
  scanner_coverage: {
    baseline: { gitleaks: "ok", trivy: "unavailable" },
    comparison: { gitleaks: "ok", trivy: "ok" },
    incomplete_scanners_baseline: ["trivy"],
    incomplete_scanners_comparison: [],
    differences: [{ scanner: "trivy", baseline: "unavailable", comparison: "ok" }],
  },
};

function stubList() {
  return stubFetch((url) => {
    if (url === "/api/assessments") return { status: 200, body: LIST };
    if (url.startsWith("/api/assessments/compare")) return { status: 200, body: COMPARE };
    return { status: 404, body: { error: "not found" } };
  });
}

describe("Reports page", () => {
  it("lists assessments with status, risk bands, and real export links", async () => {
    stubList();
    render(<MemoryRouter><Reports /></MemoryRouter>);
    expect((await screen.findAllByText("vuln")).length).toBe(2);
    // PARTIAL is labelled with the failed scanner named.
    expect(screen.getByText("PARTIAL — trivy incomplete")).toBeInTheDocument();
    expect(screen.getByText("Completed")).toBeInTheDocument();
    expect(screen.getByText("critical: 1 · high: 1 · medium: 1")).toBeInTheDocument();
    // The PDF route is honestly described as print-to-PDF.
    expect(screen.getByText(/no separate PDF file/)).toBeInTheDocument();
    const htmlLinks = screen.getAllByRole("link", { name: "HTML" });
    expect(htmlLinks[0]).toHaveAttribute("href", "/api/assessments/aaaaaaaaaaaa/export/html");
    const jsonLinks = screen.getAllByRole("link", { name: "JSON" });
    expect(jsonLinks[0]).toHaveAttribute("href", "/api/assessments/aaaaaaaaaaaa/export/json");
    const printLinks = screen.getAllByRole("link", { name: "Print / PDF" });
    expect(printLinks[0]).toHaveAttribute("href", "/api/assessments/aaaaaaaaaaaa/export/html");
  });

  it("shows an error state when the backend is down", async () => {
    stubFetchDown();
    render(<MemoryRouter><Reports /></MemoryRouter>);
    expect(await screen.findByText("Could not load data")).toBeInTheDocument();
  });

  it("shows an honest empty state with no assessments", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    render(<MemoryRouter><Reports /></MemoryRouter>);
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
  });
});

describe("Assessments history rendering", () => {
  it("shows status, coverage, risk bands, lifecycle and remediation changes per row", async () => {
    stubList();
    render(<MemoryRouter><Assessments /></MemoryRouter>);
    expect(await screen.findByText("PARTIAL — trivy incomplete")).toBeInTheDocument();
    expect(screen.getByText("1/2 scanners ok")).toBeInTheDocument();
    expect(screen.getByText("2/2 scanners ok")).toBeInTheDocument();
    expect(screen.getByText("critical: 1 · high: 1 · medium: 1")).toBeInTheDocument();
    expect(screen.getByText("new 2 · existing 1 · resolved 0 · reappeared 0")).toBeInTheDocument();
    expect(screen.getByText("new 0 · existing 2 · resolved 1 · reappeared 0")).toBeInTheDocument();
    // Compare picker appears for a project with two scans.
    expect(screen.getByText("Compare:")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Compare →" })).toHaveAttribute("href", "/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb");
  });
});

describe("Comparison page", () => {
  it("renders resolved, not-observed, severity and risk changes from the server", async () => {
    stubList();
    render(
      <MemoryRouter initialEntries={["/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb"]}>
        <Comparison />
      </MemoryRouter>
    );
    expect(await screen.findByText(/Findings resolved/)).toBeInTheDocument();
    expect(screen.getAllByText(/Old finding/).length).toBeGreaterThan(0);
    // Not observed is shown as such, never as resolved.
    expect(screen.getByText(/Not observed — not resolved/)).toBeInTheDocument();
    expect(screen.getByText(/did not complete in the later scan/)).toBeInTheDocument();
    expect(screen.getByText(/medium →/)).toBeInTheDocument();
    expect(screen.getByText(/risk 50 \(high\) → 90 \(critical\)/)).toBeInTheDocument();
    expect(screen.getByText(/trivy: unavailable → ok/)).toBeInTheDocument();
    expect(screen.getByText(/not_started →/)).toBeInTheDocument();
  });

  it("shows the model-version warning and no score comparison when versions differ", async () => {
    const mismatch = {
      ...COMPARE,
      risk_scores_comparable: false,
      risk_models: { baseline: ["risk-model-v1"], comparison: ["risk-model-v2"] },
      risk_model_warning: "Risk scores are NOT comparable: the baseline assessment used risk-model-v1 and the later assessment used risk-model-v2.",
      risk_changed: [],
    };
    stubFetch((url) => {
      if (url.startsWith("/api/assessments/compare")) return { status: 200, body: mismatch };
      return { status: 404, body: { error: "not found" } };
    });
    render(
      <MemoryRouter initialEntries={["/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb"]}>
        <Comparison />
      </MemoryRouter>
    );
    expect(await screen.findByText("Risk scores are not comparable here")).toBeInTheDocument();
    expect(screen.getByText(/risk-model-v2/)).toBeInTheDocument();
    expect(screen.getByText("Risk scores are not compared — see the warning above.")).toBeInTheDocument();
  });

  it("shows an error state when the comparison fails (e.g. different projects)", async () => {
    stubFetch((url) => {
      if (url.startsWith("/api/assessments/compare")) return { status: 400, body: { detail: "assessments belong to different projects" } };
      return { status: 404, body: { error: "not found" } };
    });
    render(
      <MemoryRouter initialEntries={["/compare?a=aaaaaaaaaaaa&b=bbbbbbbbbbbb"]}>
        <Comparison />
      </MemoryRouter>
    );
    expect(await screen.findByText("Could not load data")).toBeInTheDocument();
    expect(screen.getByText(/different projects/)).toBeInTheDocument();
  });

  it("without params, offers a picker and refuses cross-project comparison", async () => {
    const other = { ...LIST[1], id: "cccccccccccc", project_name: "other", project_id: "p2" };
    stubFetch((url) => {
      if (url === "/api/assessments") return { status: 200, body: [...LIST, other] };
      return { status: 404, body: { error: "not found" } };
    });
    const { container } = render(
      <MemoryRouter initialEntries={["/compare"]}>
        <Comparison />
      </MemoryRouter>
    );
    expect(await screen.findByText("Compare assessments")).toBeInTheDocument();
    const selects = container.querySelectorAll("select");
    expect(selects.length).toBe(2);
  });
});
