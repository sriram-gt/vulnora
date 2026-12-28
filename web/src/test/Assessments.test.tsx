import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import Assessments from "../pages/Assessments";
import Comparison from "../pages/Comparison";
import Settings from "../pages/Settings";
import { stubFetch } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
});

/** Two DIFFERENT projects that share a directory basename ("vuln"):
 * same project_name, different project_id and different target path.
 * Grouping / counting / same-project checks must use the project
 * identity, never the display name (F5, Phase 8 review). */
function summary(overrides: Record<string, unknown>) {
  return {
    id: "aabbccddeeff",
    project_name: "vuln",
    target: "/tmp/one/vuln",
    created_at: "2026-12-01T10:00:00+00:00",
    total: 5,
    by_severity: { critical: 1, high: 2, medium: 2, low: 0, info: 0 },
    scanner_status: { semgrep: "ok", trivy: "ok" },
    project_id: "1111111111111111111111111111111111111111111111111111111111111111",
    by_risk_band: {},
    lifecycle_summary: { new: 5, existing: 0, resolved: 0, reappeared: 0, coverage_gap: 0 },
    incomplete_scanners: [],
    scan_mode: "full",
    previous_assessment_id: null,
    remediation_changes: 0,
    ...overrides,
  };
}

const PROJ_A = summary({ id: "aaaaaaaaaaaa", created_at: "2026-12-01T10:00:00+00:00" });
const PROJ_A2 = summary({ id: "aaaaaaaaaaab", created_at: "2026-12-01T11:00:00+00:00" });
const PROJ_B = summary({
  id: "bbbbbbbbbbbb",
  target: "/tmp/two/vuln",
  created_at: "2026-12-01T10:00:00+00:00",
  project_id: "2222222222222222222222222222222222222222222222222222222222222222",
});
const PROJ_B2 = summary({
  id: "bbbbbbbbbbbc",
  target: "/tmp/two/vuln",
  created_at: "2026-12-01T11:00:00+00:00",
  project_id: "2222222222222222222222222222222222222222222222222222222222222222",
});

describe("project identity, not project name (F5)", () => {
  it("Assessments groups by project identity: same-name projects stay separate", async () => {
    stubFetch((url) => {
      if (url === "/api/assessments") return { status: 200, body: [PROJ_A2, PROJ_B2, PROJ_A, PROJ_B] };
      return { status: 404, body: { error: "not found" } };
    });
    render(
      <MemoryRouter initialEntries={["/assessments"]}>
        <Routes><Route path="/assessments" element={<Assessments />} /></Routes>
      </MemoryRouter>
    );
    // Two groups of 2 — not one conflated group of 4.
    expect(await screen.findAllByText(/2 assessments/)).toHaveLength(2);
    expect(screen.queryByText(/4 assessments/)).not.toBeInTheDocument();
    // Each group offers its own compare picker (two "Compare:" labels).
    expect(screen.getAllByText("Compare:")).toHaveLength(2);
    // The first group's baseline select holds only its own project's ids.
    const selects = screen.getAllByRole("combobox");
    const firstOptions = [...(selects[0] as HTMLSelectElement).options].map((o) => o.value);
    expect(firstOptions).toEqual(["aaaaaaaaaaab", "aaaaaaaaaaaa"]);
    // The initial comparison reads forward, from the previous scan to the latest.
    expect(selects[0]).toHaveValue(PROJ_A.id);
    expect(selects[1]).toHaveValue(PROJ_A2.id);
    expect(screen.getAllByRole("link", { name: "Compare →" })[0]).toHaveAttribute(
      "href", `/compare?a=${PROJ_A.id}&b=${PROJ_A2.id}`,
    );
  });

  it("Comparison picker refuses two same-name, different-project assessments", async () => {
    // No project_id on either row (legacy rows): the old code fell
    // back to project_name, which matches, and offered the
    // comparison; the fix falls back to the project path, which
    // differs, and refuses it.
    const legacyA = summary({ id: "aaaaaaaaaaaa", project_id: null, target: "/tmp/one/vuln" });
    const legacyB = summary({ id: "bbbbbbbbbbbb", project_id: null, target: "/tmp/two/vuln" });
    stubFetch((url) => {
      if (url === "/api/assessments") return { status: 200, body: [legacyA, legacyB] };
      return { status: 404, body: { error: "not found" } };
    });
    render(
      <MemoryRouter initialEntries={["/compare"]}>
        <Routes><Route path="/compare" element={<Comparison />} /></Routes>
      </MemoryRouter>
    );
    fireEvent.change(await screen.findByLabelText("Baseline assessment"), { target: { value: "aaaaaaaaaaaa" } });
    fireEvent.change(screen.getByLabelText("Later assessment"), { target: { value: "bbbbbbbbbbbb" } });
    expect(await screen.findByText(/These are different projects/)).toBeInTheDocument();
  });

  it("Settings counts distinct project identities, not distinct names", async () => {
    stubFetch((url) => {
      if (url === "/api/health") return { status: 200, body: { status: "ok", version: "0.1.0", mode: "local-prototype" } };
      if (url === "/api/assessments") return { status: 200, body: [PROJ_A, PROJ_A2, PROJ_B, PROJ_B2] };
      return { status: 404, body: { error: "not found" } };
    });
    render(<Settings />);
    expect(await screen.findByText("4 assessments stored across 2 projects.")).toBeInTheDocument();
  });
});
