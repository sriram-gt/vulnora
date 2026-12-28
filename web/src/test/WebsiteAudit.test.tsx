import { afterEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Shell } from "../App";
import { clearCsrfToken } from "../api";
import WebsiteAudit from "../pages/WebsiteAudit";
import { parseWebsiteReport } from "../websiteReport";
import { stubFetch } from "./helpers";

const target = "https://deployment.example";
const endpoint = "/api/website-audits";
const complete = {
  mode: "passive-website", status: "complete", target, checked_at: "2026-12-26T10:00:00Z",
  http_status: 200, findings: [],
  coverage: ["response", "transport", "response_headers", "page_markup"].map(check => ({ check, status: "observed", detail: "Checked this response." })),
  limitations: ["No server-side access controls were tested."],
};
function form() {
  return {
    url: screen.getByLabelText("Website URL"),
    consent: screen.getByRole("checkbox", { name: "I own this website or am authorized to assess it" }),
    run: screen.getByRole("button", { name: "Run website audit" }),
  };
}
function setTarget(value = target) { fireEvent.change(form().url, { target: { value } }); }
function submit(value = target) {
  setTarget(value);
  fireEvent.click(form().consent);
  fireEvent.click(form().run);
}
function renderPage() {
  return render(<MemoryRouter><WebsiteAudit /></MemoryRouter>);
}
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); vi.useRealTimers(); clearCsrfToken(); });

describe("website report validation", () => {
  const finding = {
    rule_id: "TEST-1", severity: "low", confidence: "observed",
    title: "Review policy", evidence: "Fixture.", remediation: "Review the configuration.",
  };
  it.each([
    { findings: [finding, finding] },
    { findings: [{ ...finding, confidence: "high" }] },
    { findings: [{ ...finding, rule_id: "bad rule" }] },
    { findings: [{ ...finding, rule_id: "a".repeat(97) }] },
    { findings: [{ ...finding, title: "   " }] },
    { findings: [{ ...finding, evidence: "line one\nline two" }] },
    { findings: [{ ...finding, evidence: "direction\u202Eoverride" }] },
    { findings: [{ ...finding, evidence: "\uD800" }] },
    { findings: [{ ...finding, remediation: "x".repeat(1025) }] },
    { findings: Array.from({ length: 129 }, (_, i) => ({ ...finding, rule_id: "TEST-" + i })) },
    { limitations: Array.from({ length: 17 }, () => "Fixture.") },
    { limitations: ["not\u00a0printable"] },
    { coverage: complete.coverage.map(c => ({ ...c, detail: "\t" })) },
    { checked_at: "0000-01-01T00:00:00Z" },
    { status: "partial", http_status: 103, coverage: complete.coverage.map(c => c.check === "page_markup" ? { ...c, status: "not_checked" } : c) },
  ])("rejects invalid metadata instead of displaying or exporting it", override => {
    expect(() => parseWebsiteReport({ ...complete, ...override })).toThrow(/Invalid website audit report/);
  });

  it("accepts the observed and limited-sample confidence values and printable Unicode up to the code point cap", () => {
    const evidence = "🌱".repeat(1024);
    const report = { ...complete, findings: [
      { ...finding, title: "Réglage — 設定", evidence },
      { ...finding, rule_id: "TEST-2", confidence: "limited-sample" },
    ] };
    expect(parseWebsiteReport(report)).toEqual(report);
    expect(() => parseWebsiteReport({ ...report, findings: [{ ...finding, evidence: evidence + "🌱" }] })).toThrow();
  });
});

describe("deployed website audit", () => {
  it("logs in on the audit route, requires consent, and POSTs once to Vulnora (never to the website)", async () => {
    const evidence = "<img src=/not-loaded alt=example>";
    const mock = stubFetch(url => {
      if (url === "/api/auth/status") return { status: 200, body: { auth_configured: true } };
      if (url === "/api/security-status") return { status: 401, body: { detail: "authentication required" } };
      if (url === "/api/auth/login") return { status: 200, body: { csrf_token: "test-csrf", expires_at: "2026-12-27T10:00:00Z" } };
      if (url === endpoint) return { status: 200, body: { ...complete, findings: [{
        title: "Review the page policy", severity: "low", rule_id: "TEST-1", evidence,
        remediation: "Set a policy appropriate for your site.", confidence: "observed",
      }] } };
      throw new Error("Unexpected outbound request");
    });
    render(<MemoryRouter initialEntries={["/website-audits"]}><Shell /></MemoryRouter>);
    expect(await screen.findByText("Log in to Vulnora")).toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Server token"), { target: { value: "fixture-token" } });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    await screen.findByRole("heading", { name: "Website audit" });
    setTarget(target + "/page");
    expect(form().run).toBeDisabled();
    expect(mock.mock.calls.filter(([u]) => u === endpoint)).toHaveLength(0);
    fireEvent.click(form().consent);
    fireEvent.click(form().run);
    const result = await screen.findByRole("region", { name: "Audit result" });
    expect(within(result).getByText("Passive checks complete")).toBeInTheDocument();
    expect(within(result).getByText(evidence)).toBeInTheDocument();
    expect(result.querySelector("img, iframe, a, form")).toBeNull();
    expect(within(result).getByText("No server-side access controls were tested.")).toBeInTheDocument();
    expect(within(result).getByText(/HTTP 200/)).toHaveTextContent(target);
    const writes = mock.mock.calls.filter(([u]) => u === endpoint);
    expect(writes).toHaveLength(1);
    const init = writes[0][1]!;
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");
    expect(init.headers).toMatchObject({ "X-Vulnora-CSRF": "test-csrf" });
    expect(JSON.parse(String(init.body))).toEqual({ url: target + "/page", authorized: true });
    expect(mock.mock.calls.every(([u]) => u.startsWith("/api/"))).toBe(true);
  });

  it("explains scope before consent and offers a local jump only when a report exists", async () => {
    const mock = stubFetch(() => ({ status: 200, body: complete }));
    renderPage();
    const scope = screen.getByRole("complementary", { name: "Audit scope" });
    expect(scope).toHaveTextContent("at most one read-only GET request");
    expect(scope).toHaveTextContent("does not follow redirects");
    expect(form().consent).not.toBeChecked();
    expect(screen.queryByRole("link", { name: "View audit result" })).not.toBeInTheDocument();
    expect(mock).not.toHaveBeenCalled();
    submit(target + "/private-path");
    const result = await screen.findByRole("region", { name: "Audit result" });
    expect(screen.getByRole("link", { name: "View audit result" })).toHaveAttribute("href", "#" + result.id);
    expect(result).toHaveAttribute("tabindex", "-1");
    expect(within(result).getByRole("region", { name: "Coverage" })).toHaveTextContent("4 of 4");
    expect(within(result).getByRole("region", { name: "Configuration observations" })).toHaveTextContent("not a security clearance");
    expect(within(result).getByRole("region", { name: "Limits of this report" })).toHaveTextContent(complete.limitations[0]);
    expect(result).not.toHaveTextContent("private-path");
    fireEvent.click(screen.getByRole("button", { name: "Clear from page" }));
    expect(screen.queryByRole("link", { name: "View audit result" })).not.toBeInTheDocument();
    expect(mock).toHaveBeenCalledTimes(1);
  });

  it("resets permission and stale results when the target changes; duplicate submission cannot run while pending", async () => {
    let finish!: (r: { status: number; body: unknown }) => void;
    const mock = stubFetch(() => new Promise(resolve => { finish = resolve; }));
    renderPage();
    submit();
    expect(screen.getByRole("status")).toHaveTextContent("Checking the supplied URL");
    expect(form().url).toBeDisabled();
    fireEvent.submit(screen.getByRole("form", { name: "Start website audit" }));
    expect(mock).toHaveBeenCalledTimes(1);
    finish({ status: 200, body: complete });
    expect(await screen.findByText("Passive checks complete")).toBeInTheDocument();
    expect(screen.getByText(/not a security clearance/i)).toBeInTheDocument();
    setTarget("https://second.example");
    expect(form().consent).not.toBeChecked();
    expect(form().run).toBeDisabled();
    expect(screen.queryByRole("region", { name: "Audit result" })).not.toBeInTheDocument();
  });

  it("requires fresh confirmation on a rerun and removes the previous report if the rerun fails", async () => {
    const mock = stubFetch(() => mock.mock.calls.length === 1 ? { status: 200, body: complete } : { status: 429, body: {} });
    renderPage();
    submit(target + "/private-path");
    await screen.findByRole("region", { name: "Audit result" });
    expect(screen.getByRole("status")).toHaveTextContent("Passive checks complete. Results and coverage");
    expect(form().consent).not.toBeChecked();
    expect(form().consent).toHaveAccessibleDescription(/applies to one request/);
    expect(form().run).toBeDisabled();
    fireEvent.submit(screen.getByRole("form", { name: "Start website audit" }));
    expect(mock).toHaveBeenCalledTimes(1);
    fireEvent.click(form().consent);
    fireEvent.click(form().run);
    expect(await screen.findByRole("alert")).toHaveTextContent("server is busy");
    expect(screen.queryByRole("region", { name: "Audit result" })).not.toBeInTheDocument();
    expect(form().consent).not.toBeChecked();
    expect(mock).toHaveBeenCalledTimes(2);
    fireEvent.click(screen.getByRole("button", { name: "Clear from page" }));
    expect(form().url).toHaveValue("");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(mock).toHaveBeenCalledTimes(2);
  });

  it.each([200, 400])("clearing a pending request discards its late %i response without retrying", async status => {
    let finish!: (r: { status: number; body: unknown }) => void;
    const mock = stubFetch(() => new Promise(resolve => { finish = resolve; }));
    renderPage();
    submit(target + "/private-path");
    fireEvent.click(screen.getByRole("button", { name: "Clear from page" }));
    expect(form().url).toHaveValue("");
    expect(form().url).toBeDisabled();
    expect(screen.getByRole("status")).toHaveTextContent("Waiting for the previous request");
    expect(form().consent).not.toBeChecked();
    await act(async () => finish({ status, body: status === 200 ? complete : {} }));
    expect(form().url).toBeEnabled();
    expect(screen.getByRole("status")).toBeEmptyDOMElement();
    expect(form().run).toBeDisabled();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download JSON report" })).not.toBeInTheDocument();
    expect(screen.queryByRole("region", { name: "Audit result" })).not.toBeInTheDocument();
    expect(mock).toHaveBeenCalledTimes(1);
  });

  it("filters locally and downloads the full projected report without form or transport data", async () => {
    const finding = (title: string, severity: string) => ({
      title, severity, rule_id: "fixture." + severity, confidence: "observed",
      evidence: "Fixture observation.", remediation: "Review the app configuration.",
    });
    const findings = [finding("First observation", "medium"), finding("Second observation", "info")];
    const marker = "DONT-EXPORT-fixture";
    const coverage = complete.coverage.map(c => ({ ...c, status: c.check === "page_markup" ? "partial" : "observed" }));
    const mock = stubFetch(() => ({ status: 200, body: {
      ...complete, status: "partial", raw_body: marker,
      findings: findings.map(f => ({ ...f, secret: marker })),
      coverage: coverage.map(c => ({ ...c, raw_headers: marker })),
    } }));
    const create = vi.fn<(_blob: Blob) => string>().mockReturnValue("blob:fixture");
    const revoke = vi.fn();
    vi.stubGlobal("URL", class extends URL { static createObjectURL = create; static revokeObjectURL = revoke; });
    let name = "", href = "";
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
      name = this.download;
      href = this.href;
    });
    renderPage();
    submit(target + "/private-fixture-path");
    const region = await screen.findByRole("region", { name: "Audit result" });
    const view = within(region);
    expect(view.getByText(/3 of 4 reported check areas fully observed/)).toBeInTheDocument();
    const filter = view.getByLabelText("Filter by severity");
    expect(view.getByText("Showing 2 of 2 observations.")).toBeInTheDocument();
    fireEvent.change(filter, { target: { value: "medium" } });
    expect(view.getByText("Showing 1 of 2 observations.")).toBeInTheDocument();
    expect(view.getByText("First observation")).toBeInTheDocument();
    expect(view.queryByText("Second observation")).not.toBeInTheDocument();
    fireEvent.change(filter, { target: { value: "critical" } });
    expect(view.getByText(/No observations match this filter/)).toBeInTheDocument();
    expect(view.getByText("Showing 0 of 2 observations.")).toBeInTheDocument();
    expect(view.queryByText(/No configuration concerns/)).not.toBeInTheDocument();
    expect(view.getByText("Partial audit")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Partial audit. Results and coverage");
    expect(view.getByRole("button", { name: "Download JSON report" })).toHaveAccessibleDescription(/regardless of the filter/);
    expect(view.getByText("No server-side access controls were tested.")).toBeInTheDocument();
    vi.useFakeTimers();
    fireEvent.click(view.getByRole("button", { name: "Download JSON report" }));
    expect(name).toBe("vulnora-website-audit.json");
    expect(href).toBe("blob:fixture");
    expect(create).toHaveBeenCalledTimes(1);
    expect(mock).toHaveBeenCalledTimes(1);
    vi.runOnlyPendingTimers();
    expect(revoke).toHaveBeenCalledWith("blob:fixture");
    vi.useRealTimers();
    const blob = create.mock.calls[0][0];
    const json = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.onerror = reject;
      reader.readAsText(blob);
    });
    expect(JSON.parse(json)).toEqual({ ...complete, status: "partial", coverage, findings });
    expect(json).not.toContain(marker);
    expect(json).not.toContain("private-fixture-path");
    fireEvent.change(filter, { target: { value: "all" } });
    expect(view.getByText("Second observation")).toBeInTheDocument();
    setTarget(target + "/another");
    expect(screen.queryByRole("button", { name: "Download JSON report" })).not.toBeInTheDocument();
    expect(form().consent).not.toBeChecked();
  });

  it("retains the report and makes no new request if a local download cannot start", async () => {
    const mock = stubFetch(() => ({ status: 200, body: complete }));
    vi.stubGlobal("URL", class extends URL { static createObjectURL = () => { throw new Error("not supported"); }; });
    renderPage();
    submit();
    fireEvent.click(await screen.findByRole("button", { name: "Download JSON report" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/could not be downloaded/);
    expect(screen.getByText("Passive checks complete")).toBeInTheDocument();
    expect(mock).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["partial", "Partial audit", 302, "observed", "Some checks could not be completed."],
    ["failed", "Audit failed", null, "failed", "Its security is unknown."],
  ])("never represents a %s report with zero findings as a pass", async (status, title, http_status, checkStatus, message) => {
    stubFetch(() => ({ status: 200, body: { ...complete, status, http_status, coverage: [
      { check: "response", status: checkStatus, detail: "Only the supplied URL was requested." },
      { check: "transport", status: "not_checked", detail: "No connection metadata." },
      { check: "response_headers", status: "not_checked", detail: "No headers inspected." },
      { check: "page_markup", status: "not_checked", detail: "No page was inspected." },
    ] } }));
    renderPage();
    submit();
    const result = await screen.findByRole("region", { name: "Audit result" });
    expect(result).toHaveTextContent(String(title));
    expect(result).toHaveTextContent(String(message));
    expect(result).toHaveTextContent("Not checked");
    expect(result).not.toHaveTextContent(/No configuration concerns were observed|Passive checks complete/);
  });

  it.each(["https://private:example@deployment.example", target + "?key=fixture", target + "#private",
    "ftp://deployment.example", "https://deployment.example:8443"])("does not forward an inadmissible URL", raw => {
    const mock = stubFetch(() => ({ status: 400, body: {} }));
    renderPage();
    submit(raw);
    expect(mock).not.toHaveBeenCalled();
    expect(screen.getByRole("alert")).toHaveTextContent("Leave out credentials");
    expect(form().url).toHaveAttribute("aria-invalid", "true");
    setTarget();
    expect(form().url).not.toHaveAttribute("aria-invalid");
  });

  it.each([
    { status: 409, body: { detail: "busy" }, message: "server is busy" },
    { status: 403, body: { detail: "missing csrf" }, message: "sign in again" },
    { status: 400, body: { detail: "refused" }, message: "URL or authorization rejected" },
    { status: 200, body: { ...complete, checked_at: "2026-02-30T00:00:00Z" }, message: "did not return a usable" },
    { status: 200, body: { ...complete, limitations: [] }, message: "did not return a usable" },
    { status: 200, body: { ...complete, http_status: 206 }, message: "did not return a usable" },
    { status: 200, body: { ...complete, status: "partial" }, message: "did not return a usable" },
    { status: 200, body: { ...complete, status: "partial", coverage: complete.coverage.slice(1) }, message: "did not return a usable" },
    { status: 200, body: { ...complete, coverage: [] }, message: "did not return a usable" },
    { status: 200, body: { ...complete, status: ["complete"] }, message: "did not return a usable" },
    { status: 200, body: { ...complete, status: "failed" }, message: "did not return a usable" },
    { status: 200, body: { ...complete, target: "https://another.example" }, message: "did not return a usable" },
    { status: 200, body: { ...complete, coverage: [...complete.coverage, complete.coverage[0]] }, message: "did not return a usable" },
    { status: 200, body: { ...complete, coverage: [{ check: "page_markup", status: "not_checked", detail: "Not checked." }] }, message: "did not return a usable" },
  ])("displays an error rather than a stale or malformed report: $message", async ({ status, body, message }) => {
    stubFetch(() => ({ status, body }));
    renderPage();
    submit();
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(screen.queryByRole("region", { name: "Audit result" })).not.toBeInTheDocument();
    expect(form().run).toBeDisabled();
    expect(form().consent).not.toBeChecked();
  });
});
