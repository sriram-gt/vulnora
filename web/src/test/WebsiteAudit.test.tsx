import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Shell } from "../App";
import { clearCsrfToken } from "../api";
import WebsiteAudit from "../pages/WebsiteAudit";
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
afterEach(() => { vi.unstubAllGlobals(); clearCsrfToken(); });

describe("deployed website audit", () => {
  it("logs in on the audit route, requires consent, and POSTs once to Vulnora (never to the website)", async () => {
    const evidence = "<img src=/not-loaded alt=example>";
    const mock = stubFetch(url => {
      if (url === "/api/auth/status") return { status: 200, body: { auth_configured: true } };
      if (url === "/api/security-status") return { status: 401, body: { detail: "authentication required" } };
      if (url === "/api/auth/login") return { status: 200, body: { csrf_token: "test-csrf", expires_at: "2026-12-27T10:00:00Z" } };
      if (url === endpoint) return { status: 200, body: { ...complete, findings: [{
        title: "Review the page policy", severity: "low", rule_id: "TEST-1", evidence,
        remediation: "Set a policy appropriate for your site.", confidence: "high",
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

  it.each([
    ["partial", "Partial audit", 302, "partial", "Some checks could not be completed."],
    ["failed", "Audit failed", null, "failed", "Its security is unknown."],
  ])("never represents a %s report with zero findings as a pass", async (status, title, http_status, checkStatus, message) => {
    stubFetch(() => ({ status: 200, body: { ...complete, status, http_status, coverage: [
      { check: "response", status: checkStatus, detail: "Only the supplied URL was requested." },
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
  });

  it.each([
    { status: 409, body: { detail: "busy" }, message: "server is busy" },
    { status: 403, body: { detail: "missing csrf" }, message: "sign in again" },
    { status: 400, body: { detail: "refused" }, message: "URL or authorization rejected" },
    { status: 200, body: { ...complete, coverage: [] }, message: "did not return a usable" },
    { status: 200, body: { ...complete, coverage: [{ check: "page_markup", status: "not_checked", detail: "Not checked." }] }, message: "did not return a usable" },
  ])("displays an error rather than a stale or malformed report: $message", async ({ status, body, message }) => {
    stubFetch(() => ({ status, body }));
    renderPage();
    submit();
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(screen.queryByRole("region", { name: "Audit result" })).not.toBeInTheDocument();
    expect(form().run).toBeEnabled();
  });
});
