import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Dashboard from "../pages/Dashboard";
import type { Finding } from "../api";
import { stubFetch, stubFetchDown } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
});

const LIST = [
  {
    id: "aabbccddeeff", project_name: "vuln", target: "/tmp/vuln",
    created_at: "2026-12-01T10:00:00+00:00", total: 3,
    by_severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0 },
    scanner_status: { gitleaks: "ok", trivy: "unavailable: trivy binary not found" },
  },
];

function finding(id: string, severity: string, band?: string): Finding {
  return {
    id, title: `Finding ${id}`, description: "d", category: "test",
    severity, confidence: "single-source", asset: "app/page.ts",
    source_scanner: "semgrep", rule_id: "RULE-1", evidence: [],
    impact: "i", remediation: "r", status: "open", provenance: "deterministic",
    first_seen: "2026-12-01T00:00:00+00:00", last_seen: "2026-12-01T00:00:00+00:00",
    risk: band
      ? { model_version: "risk-model-v1", score: 90, band, severity,
          applicability: { status: "applicable" }, reachability: { status: "unproven" },
          confidence: { level: "corroborated" }, exposure: { level: "unknown" } }
      : null,
  } as unknown as Finding;
}

const DETAIL = {
  ...LIST[0],
  discovery: {},
  summary: { total: 3, by_severity: { critical: 1, high: 1, medium: 1, low: 0, info: 0 } },
  scanner_details: {
    gitleaks: { status: "ok", detail: "", duration_s: 0.5, report_bytes: 10, retries: 0, findings: 2, cached: false, cache_status: "miss", cache_key: "00", scoped: false },
    trivy: { status: "unavailable", detail: "trivy binary not found", duration_s: 0.01, report_bytes: 0, retries: 0, findings: 0, cached: false, cache_status: "miss", cache_key: "00", scoped: false },
  },
  incomplete_scanners: ["trivy"],
  findings: [finding("f1", "critical", "critical"), finding("f2", "high", "high"), finding("f3", "medium")],
};

function stubOverview() {
  return stubFetch((url) => {
    if (url === "/api/assessments") return { status: 200, body: LIST };
    if (url === "/api/assessments/aabbccddeeff") return { status: 200, body: DETAIL };
    return { status: 404, body: { error: "not found" } };
  });
}

describe("Overview page", () => {
  it("renders severity + risk distributions and scanner coverage from live API data", async () => {
    stubOverview();
    render(<MemoryRouter><Dashboard /></MemoryRouter>);
    expect(await screen.findByText("Severity distribution — 3 findings")).toBeInTheDocument();
    expect(screen.getByText("Risk-band distribution (risk-model-v1)")).toBeInTheDocument();
    expect(screen.getByText(/not proof it is exploitable in this application/)).toBeVisible();
    expect(screen.getByText(/reachability in this application is unproven/)).toBeVisible();
    // Scanner coverage comes from scanner_details, with the real failure shown.
    expect(screen.getByText("Scanner coverage — latest assessment")).toBeInTheDocument();
    expect(screen.getByText("trivy binary not found")).toBeInTheDocument();
    expect(screen.getAllByText("unavailable").length).toBeGreaterThan(0);
    // The partial scan is labelled PARTIAL with the scanner named.
    expect(screen.getByText(/PARTIAL — incomplete coverage/)).toBeInTheDocument();
    // One finding has no risk record; the page says so honestly.
    expect(screen.getByText("1 of 3 findings carry no risk assessment (pre-Phase-7 records).")).toBeInTheDocument();
    // Recent assessments table shows the same assessment.
    expect(screen.getByText("Recent assessments")).toBeInTheDocument();
    expect(within(screen.getByRole("region", { name: "Recent assessments" })).getByRole("link", { name: /vuln/ })).toHaveAttribute("href", "/assessments/aabbccddeeff");
  });

  it("shows an honest empty state with no assessments", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    render(<MemoryRouter><Dashboard /></MemoryRouter>);
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
    expect(screen.queryByText(/Severity distribution/)).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Start a scan" })).toHaveAttribute("href", "/scans");
    expect(screen.getByRole("link", { name: "Audit a website" })).toHaveAttribute("href", "/website-audits");
    expect(screen.queryByText("Total findings")).not.toBeInTheDocument();
  });

  it("shows an error state when the backend is unreachable", async () => {
    stubFetchDown();
    render(<MemoryRouter><Dashboard /></MemoryRouter>);
    expect(await screen.findByText("Could not load data")).toBeInTheDocument();
    expect(screen.getByText(/Could not reach the backend/)).toBeInTheDocument();
  });

  it("falls back to summary.total when the detail response has no top-level total", async () => {
    // GET /api/assessments/{id} returns the stored JSON, which carries
    // the total only inside `summary` — the AssessmentSummary type
    // declares a top-level `total` that the detail endpoint does not
    // send. The headline must still read the real count, never blank.
    const { total: _omitted, ...noTopTotal } = DETAIL;
    stubFetch((url) => {
      if (url === "/api/assessments") return { status: 200, body: LIST };
      if (url === "/api/assessments/aabbccddeeff") return { status: 200, body: noTopTotal };
      return { status: 404, body: { error: "not found" } };
    });
    render(<MemoryRouter><Dashboard /></MemoryRouter>);
    expect(await screen.findByText("Severity distribution — 3 findings")).toBeInTheDocument();
  });

  it("recovers the latest assessment on retry without reloading history or starting scans", async () => {
    let attempts = 0;
    const fetch = stubFetch((url) => {
      if (url === "/api/assessments") return { status: 200, body: LIST };
      if (url === "/api/assessments/aabbccddeeff") {
        if (++attempts === 1) return { status: 503, body: { detail: "unavailable" } };
        return { status: 200, body: DETAIL };
      }
      return { status: 404, body: {} };
    });
    render(<MemoryRouter><Dashboard /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Severity distribution — 3 findings")).toBeInTheDocument();
    expect(screen.queryByText("Could not load data")).not.toBeInTheDocument();
    expect(fetch.mock.calls.filter(([url]) => url === "/api/assessments")).toHaveLength(1);
    expect(fetch.mock.calls.some(([, init]) => init?.method === "POST")).toBe(false);
  });

  it("shows an error state when the latest assessment fails to load", async () => {
    stubFetch((url) => {
      if (url === "/api/assessments") return { status: 200, body: LIST };
      return { status: 500, body: { error: "database unavailable" } };
    });
    render(<MemoryRouter><Dashboard /></MemoryRouter>);
    expect(await screen.findByText("Could not load data")).toBeInTheDocument();
    expect(screen.getByText(/database unavailable/)).toBeInTheDocument();
    // The recent-assessments list still renders from the list response.
    expect(screen.getByText("Recent assessments")).toBeInTheDocument();
  });
});
