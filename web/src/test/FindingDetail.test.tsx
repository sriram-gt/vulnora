import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import FindingDetail from "../pages/FindingDetail";
import type { Finding } from "../api";
import { stubFetch } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
});

const CANON = "38e4b1abbe7e0357";

function detail(over: Partial<Finding> = {}): Finding {
  return {
    id: CANON, canonical_id: CANON, title: "service-role key in browser code",
    description: "A Supabase service-role key is exposed in browser code.",
    category: "secret", severity: "critical", confidence: "corroborated",
    cwe: null, cve: null, owasp: null, package: null, installed_version: null,
    fixed_version: null, asset: "lib/client.ts", source_scanner: "semgrep",
    rule_id: "service-role", evidence: [
      { file: "lib/client.ts", line: 5, excerpt: "const key = 'eyJ…'", scanner_rule_id: "service-role" },
    ],
    impact: "Full database access from the browser.", remediation: "Rotate the key.",
    status: "open", provenance: "deterministic",
    first_seen: "2026-11-01T00:00:00+00:00", last_seen: "2026-11-02T00:00:00+00:00",
    assessment_id: "bbccddeeff00",
    merged_from: [
      { id: "a001000000000001", rule_id: "jwt-token", source_scanner: "gitleaks", asset: ".env.local", title: "jwt token", severity: "critical" },
    ],
    lifecycle: "existing", disposition: "open", sources: ["gitleaks", "semgrep"],
    severities_by_source: { gitleaks: "critical", semgrep: "critical" },
    severity_disagreement: false,
    cvss_score: null, cvss_by_authority: {},
    remediation_detail: {
      id: "rem-1", type: "rotate-secret", title: "Rotate the service-role key",
      explanation: "Create a new key and revoke the old one.",
      applicability: "The key is in browser code.",
      verification: "verified", recommended_fixed_version: null,
      verified_at: "2026-12-01T00:00:00+00:00", limitations: ["Rotation does not revoke the old key by itself."],
    },
    remediation_state: "not_started", remediation_state_updated_at: null,
    remediation_state_history: [],
    risk: {
      model_version: "risk-model-v1", score: 100, band: "critical",
      severity: "critical",
      applicability: { status: "applicable", explanation: "Key is in browser code." },
      reachability: { status: "proven", explanation: "Browser code calls the API." },
      confidence: { level: "corroborated" }, exposure: { level: "high" },
      contributions: { severity: 100, applicability: 0, reachability: 0, confidence: 0, exposure: 10 },
      explanation: "Critical severity, applicable and proven reachable.",
      coverage_limited: false, limitations: [],
    },
    ...over,
  } as unknown as Finding;
}

function renderDetail(f: Finding) {
  // After a PATCH the page re-fetches; the stub then returns the
  // server-confirmed state, exactly as the real endpoint would.
  let patched = false;
  const fetchMock = stubFetch((url, init) => {
    if (url === `/api/assessments/bbccddeeff00/findings/${CANON}/remediation-state`
        && init?.method === "PATCH") {
      patched = true;
      return { status: 200, body: { assessment_id: "bbccddeeff00", finding_id: CANON, remediation_state: "in_progress", remediation_state_updated_at: "2026-12-02T00:00:00+00:00", project_id: "00" } };
    }
    if (url === `/api/assessments/bbccddeeff00/findings/${CANON}`) {
      return { status: 200, body: patched ? { ...f, remediation_state: "in_progress", remediation_state_updated_at: "2026-12-02T00:00:00+00:00" } : f };
    }
    return { status: 404, body: { error: "not found" } };
  });
  render(
    <MemoryRouter initialEntries={[`/assessments/bbccddeeff00/findings/${CANON}`]}>
      <Routes><Route path="/assessments/:aid/findings/:fid" element={<FindingDetail />} /></Routes>
    </MemoryRouter>
  );
  return fetchMock;
}

describe("FindingDetail (Phase 8 Milestones 4-5)", () => {
  it("renders every section from the backend response, with risk factors and model version", async () => {
    renderDetail(detail());
    expect(await screen.findByText("service-role key in browser code")).toBeInTheDocument();
    expect(screen.getByText(CANON)).toBeInTheDocument();
    expect(screen.getByText("a001000000000001")).toBeInTheDocument();
    // Risk: score + band + every factor + contributions + model version,
    // all read off the backend record (the page never computes a score).
    expect(screen.getByText("100 (critical)")).toBeInTheDocument();
    expect(screen.getByText(/Score contributions \(points, from the backend engine/)).toBeInTheDocument();
    expect(screen.getAllByText(/proven/).length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText(/corroborated/).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/severity: \+100/)).toBeInTheDocument();
    expect(screen.getByText(/Risk model: risk-model-v1/)).toBeInTheDocument();
    // Severity stays visibly distinct from risk.
    expect(screen.getByText(/Severity is the vulnerability/)).toBeInTheDocument();
    // Lifecycle / disposition / first-last seen.
    expect(screen.getByText("Lifecycle & disposition")).toBeInTheDocument();
    expect(screen.getByText("existing")).toBeInTheDocument();
    // Asset + location, scanner provenance.
    expect(screen.getByText("Affected asset & location")).toBeInTheDocument();
    expect(screen.getAllByText("lib/client.ts:5").length).toBeGreaterThan(0);
    expect(screen.getByText("Scanner provenance")).toBeInTheDocument();
    // Remediation recommendation + verification + history.
    expect(screen.getByText("Rotate the service-role key")).toBeInTheDocument();
    expect(screen.getByText("Verified")).toBeInTheDocument();
    expect(screen.getByText(/No remediation-state changes recorded/)).toBeInTheDocument();
  });

  it("shows missing fields honestly instead of inventing values", async () => {
    renderDetail(detail({
      description: "", cvss_score: null, fixed_version: null, package: null,
      risk: null, remediation_detail: null, remediation_state_history: undefined,
      lifecycle: undefined, sources: [],
    }));
    expect(await screen.findByText("service-role key in browser code")).toBeInTheDocument();
    expect(screen.getAllByText("not available").length).toBeGreaterThan(0);
    expect(screen.getByText(/Risk not assessed/)).toBeInTheDocument();
    expect(screen.getByText(/No CVSS score recorded/)).toBeInTheDocument();
    expect(screen.getByText(/only the original scanner guidance is shown/)).toBeInTheDocument();
  });

  it("shows risk limitations and the coverage warning from the backend", async () => {
    renderDetail(detail({
      risk: {
        model_version: "risk-model-v1", score: 85, band: "high", severity: "critical",
        applicability: { status: "applicable" }, reachability: { status: "unproven" },
        confidence: { level: "single-source" }, exposure: { level: "unknown" },
        contributions: { severity: 100, confidence: -5 },
        explanation: "Partial coverage.",
        coverage_limited: true,
        limitations: ["risk may be up to 5 points lower than on a full-coverage scan"],
      } as unknown as Finding["risk"],
    }));
    expect(await screen.findByText("85 (high)")).toBeInTheDocument();
    expect(screen.getAllByText(/risk may be up to 5 points lower/).length).toBeGreaterThan(0);
    expect(screen.getByText(/Partial scan — coverage was limited/)).toBeInTheDocument();
  });

  it("PATCHes the remediation state and shows the server-confirmed state", async () => {
    const fetchMock = renderDetail(detail({
      remediation_state_history: [
        { from_state: "not_started", to_state: "in_progress", at: "2026-12-02T00:00:00+00:00", reason: "manual", note: "started" },
      ],
    }));
    expect(await screen.findByText("service-role key in browser code")).toBeInTheDocument();
    // The recorded history event is shown.
    expect(screen.getByText(/Not started →/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("Save state"));
    await waitFor(() => {
      expect(fetchMock.mock.calls.some(
        ([url, init]) => String(url).includes("/remediation-state") && init?.method === "PATCH"
      )).toBe(true);
    });
    // After PATCH the page re-fetches and shows the server's state.
    await waitFor(() => {
      expect(screen.getByText(/Remediation state updated to/)).toBeInTheDocument();
    });
  });
});

it("provides keyboard-focusable destinations for evidence, location, provenance and remediation", async () => {
  renderDetail(detail());
  const jumpList = await screen.findByRole("navigation", { name: "Finding sections" });
  const links = Array.from(jumpList.querySelectorAll("a"));
  expect(links).toHaveLength(4);
  for (const link of links) {
    const id = link.hash.slice(1);
    expect(document.getElementById(id)).toHaveAttribute("tabindex", "-1");
  }
});
