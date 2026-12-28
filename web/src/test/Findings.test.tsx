import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import Findings from "../pages/Findings";
import type { Finding, PagedFindings } from "../api";
import { stubFetch } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
});

const CANON = "38e4b1abbe7e0357";

function finding(over: Partial<Finding> & { id: string }): Finding {
  return {
    title: `Finding ${over.id}`, description: "d", category: "secret",
    severity: "critical", confidence: "corroborated", asset: "lib/client.ts",
    source_scanner: "semgrep", rule_id: "service-role", evidence: [],
    impact: "i", remediation: "r", status: "open", provenance: "deterministic",
    first_seen: "2026-11-01T00:00:00+00:00", last_seen: "2026-11-02T00:00:00+00:00",
    assessment_id: "bbccddeeff00", remediation_state: "not_started",
    risk: {
      model_version: "risk-model-v1", score: 100, band: "critical",
      severity: "critical",
      applicability: { status: "applicable" },
      reachability: { status: "proven" },
      confidence: { level: "corroborated" }, exposure: { level: "high" },
    },
    ...over,
  } as unknown as Finding;
}

const CANONICAL = finding({
  id: CANON, canonical_id: CANON, title: "service-role key in browser code",
  member_count: 3, assessments_seen: 2,
  merged_from: [
    { id: "a001000000000001", rule_id: "jwt-token", source_scanner: "gitleaks", asset: ".env.local", title: "jwt token", severity: "critical" },
    { id: "a003000000000003", rule_id: "service-role", source_scanner: "semgrep", asset: "lib/client.ts", title: "service role", severity: "critical" },
  ],
  severities_by_source: { gitleaks: "critical", semgrep: "critical" },
  severity_disagreement: false,
  sources: ["gitleaks", "semgrep"],
});
const DEP = finding({
  id: "dep0000000000001", title: "CVE-2020-1: test", category: "dependency",
  severity: "high", source_scanner: "trivy", rule_id: "CVE-2020-1",
  asset: "package-lock.json", member_count: 1, assessments_seen: 1,
  remediation_state: "in_progress",
  risk: {
    model_version: "risk-model-v1", score: 90, band: "critical", severity: "high",
    applicability: { status: "applicable" }, reachability: { status: "unproven" },
    confidence: { level: "corroborated" }, exposure: { level: "unknown" },
  },
});

function pageBody(items: Finding[], total = items.length): PagedFindings {
  return {
    items, total, page: 1, page_size: 20, total_pages: 1,
    by_severity: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
    by_risk_band: { critical: 2, high: 0, medium: 0, low: 0, minimal: 0, unassessed: 0 },
  };
}

function stubFindings() {
  return stubFetch((url) => {
    if (url === "/api/assessments") return { status: 200, body: [] };
    if (url.startsWith("/api/findings")) {
      const params = new URLSearchParams(url.split("?")[1] ?? "");
      let items = [CANONICAL, DEP];
      // The stub honours the same filters the page sends, so the
      // test proves the page actually passes them to the server.
      if (params.get("severity")) items = items.filter((f) => f.severity === params.get("severity"));
      if (params.get("q")) items = items.filter((f) => f.title.toLowerCase().includes(params.get("q")!.toLowerCase()));
      const page = Number(params.get("page") ?? "1");
      const pageSize = Number(params.get("page_size") ?? "20");
      const sliced = items.slice((page - 1) * pageSize, page * pageSize);
      return { status: 200, body: pageBody(sliced, items.length) };
    }
    return { status: 404, body: { error: "not found" } };
  });
}

describe("Findings table (Phase 8 Milestone 4)", () => {
  it("renders one row per canonical finding with severity, risk score + band, and remediation state", async () => {
    const fetchMock = stubFindings();
    render(<MemoryRouter><Findings /></MemoryRouter>);
    expect(await screen.findByText("service-role key in browser code")).toBeInTheDocument();
    expect(screen.getByText("CVE-2020-1: test")).toBeInTheDocument();
    // Risk score + band from the backend risk record, severity kept distinct.
    expect(screen.getByText("100")).toBeInTheDocument();
    expect(screen.getByText("90")).toBeInTheDocument();
    // Remediation-state indicators come from the server overlay
    // (the filter select also carries these labels, so count, don't single out).
    expect(screen.getAllByText("Not started").length).toBeGreaterThan(0);
    expect(screen.getAllByText("In progress").length).toBeGreaterThan(0);
    // The server-side query was called (paged envelope, not the legacy list).
    const findingsUrl = fetchMock.mock.calls.map((c) => String(c[0]))
      .find((u) => u.includes("/api/findings"));
    expect(findingsUrl).toBeDefined();
    expect(findingsUrl).toContain("page=1");
    expect(findingsUrl).toContain("page_size=20");
    // Risk distribution uses the server facet counts.
    expect(screen.getByText(/Risk distribution \(this filter, all pages\)/)).toBeInTheDocument();
    expect(screen.getByText(/2 canonical findings match/)).toBeInTheDocument();
  });

  it("expands a canonical row to show contributing-scanner evidence and member ids", async () => {
    stubFindings();
    render(<MemoryRouter><Findings /></MemoryRouter>);
    await screen.findByText("service-role key in browser code");
    expect(screen.queryByText("a001000000000001")).not.toBeInTheDocument();
    fireEvent.click(screen.getByText("Evidence ▼"));
    expect(await screen.findByText("a001000000000001")).toBeInTheDocument();
    expect(screen.getByText(/gitleaks \/ jwt-token/)).toBeInTheDocument();
    expect(screen.getByText(/3 contributing findings grouped/)).toBeInTheDocument();
  });

  it("sends the severity filter to the server and shows the filtered page", async () => {
    const fetchMock = stubFindings();
    render(<MemoryRouter><Findings /></MemoryRouter>);
    await screen.findByText("service-role key in browser code");
    fireEvent.change(screen.getByLabelText("Filter by severity"), { target: { value: "high" } });
    await waitFor(() => {
      expect(screen.queryByText("service-role key in browser code")).not.toBeInTheDocument();
    });
    expect(screen.getByText("CVE-2020-1: test")).toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([url]) => String(url).includes("severity=high"))).toBe(true);
  });

  it("sends the search term to the server", async () => {
    const fetchMock = stubFindings();
    render(<MemoryRouter><Findings /></MemoryRouter>);
    await screen.findByText("service-role key in browser code");
    fireEvent.change(screen.getByLabelText("Search findings"), { target: { value: "CVE-2020-1" } });
    fireEvent.click(screen.getByText("Search"));
    await waitFor(() => {
      expect(screen.queryByText("service-role key in browser code")).not.toBeInTheDocument();
    });
    expect(fetchMock.mock.calls.some(([url]) => String(url).includes("q=CVE-2020-1"))).toBe(true);
  });

  it("shows an honest empty state when no findings match", async () => {
    stubFetch((url) => {
      if (url === "/api/assessments") return { status: 200, body: [] };
      if (url.startsWith("/api/findings")) return { status: 200, body: pageBody([], 0) };
      return { status: 404, body: { error: "not found" } };
    });
    render(<MemoryRouter><Findings /></MemoryRouter>);
    expect(await screen.findByText("No findings match these filters.")).toBeInTheDocument();
  });
});

describe("repository review toolbar", () => {
  it("keeps applied criteria visible when collapsed and clears them without resetting sort", async () => {
    const mock = stubFindings();
    render(<MemoryRouter><Findings /></MemoryRouter>);
    await screen.findByText(CANONICAL.title);
    fireEvent.change(screen.getByLabelText("Sort findings"), { target: { value: "title:asc" } });
    fireEvent.change(screen.getByLabelText("Filter by severity"), { target: { value: "high" } });
    await waitFor(() => expect(screen.queryByText(CANONICAL.title)).not.toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Filters \(1\)/ }));
    expect(screen.queryByLabelText("Filter by severity")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Clear search and filters" }));
    await screen.findByText(CANONICAL.title);
    const calls = mock.mock.calls.filter(([url]) => url.startsWith("/api/findings"));
    const params = new URLSearchParams(calls[calls.length - 1][0].split("?")[1]);
    expect(params.get("severity")).toBeNull();
    expect(params.get("sort_by")).toBe("title");
    expect(params.get("page")).toBe("1");
  });

  it("ignores a slow response for a previous selection", async () => {
    let resolveSlow!: (value: { status: number; body: PagedFindings }) => void;
    stubFetch((url) => {
      if (url === "/api/assessments") return { status: 200, body: [] };
      const severity = new URLSearchParams(url.split("?")[1]).get("severity");
      if (severity === "critical") return new Promise((resolve) => { resolveSlow = resolve; });
      return { status: 200, body: pageBody(severity ? [DEP] : [CANONICAL, DEP]) };
    });
    render(<MemoryRouter><Findings /></MemoryRouter>);
    await screen.findByText(CANONICAL.title);
    const select = screen.getByLabelText("Filter by severity");
    fireEvent.change(select, { target: { value: "critical" } });
    fireEvent.change(select, { target: { value: "high" } });
    await waitFor(() => expect(screen.queryByText(CANONICAL.title)).not.toBeInTheDocument());
    await act(async () => resolveSlow({ status: 200, body: pageBody([CANONICAL]) }));
    expect(screen.getByText(DEP.title)).toBeInTheDocument();
    expect(screen.queryByText(CANONICAL.title)).not.toBeInTheDocument();
  });
});
