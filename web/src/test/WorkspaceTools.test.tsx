import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Link, MemoryRouter } from "react-router-dom";
import LoginPage from "../components/LoginPage";
import Comparison from "../pages/Comparison";
import Reports from "../pages/Reports";
import Settings from "../pages/Settings";
import { stubFetch } from "./helpers";

afterEach(() => vi.unstubAllGlobals());

const rows = [
  { id: "first", project_id: "p1", project_name: "storefront", target: "/app/storefront", created_at: "2026-01-01T00:00:00Z" },
  { id: "next", project_id: "p1", project_name: "storefront", target: "/app/storefront", created_at: "2026-01-02T00:00:00Z" },
  { id: "other", project_id: "p2", project_name: "storefront", target: "/archived/storefront", created_at: "2026-01-03T00:00:00Z" },
].map((item) => ({ ...item, total: 1, by_severity: { info: 1 }, incomplete_scanners: [] }));

describe("workspace tools", () => {
  it("filters saved reports locally by path or ID and clears a zero-result filter", async () => {
    // Older stored metadata may lack a project name; the path and ID still work.
    const saved = rows.map((row) => row.id === "other" ? { ...row, project_name: null } : row);
    const fetch = stubFetch(() => ({ status: 200, body: saved }));
    render(<MemoryRouter><Reports /></MemoryRouter>);
    const q = await screen.findByRole("searchbox", { name: "Filter reports" });
    const list = screen.getByRole("list", { name: "Saved reports" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(3);
    fireEvent.change(q, { target: { value: "  ARCHIVED  " } });
    expect(screen.getByRole("status")).toHaveTextContent("1 of 3 shown");
    expect(within(list).getByRole("link", { name: "JSON" })).toHaveAttribute("href", "/api/assessments/other/export/json");
    fireEvent.change(q, { target: { value: "NEXT" } });
    expect(within(list).getByRole("link", { name: "HTML" })).toHaveAttribute("href", "/api/assessments/next/export/html");
    expect(within(list).getByText("info")).toBeInTheDocument();
    fireEvent.change(q, { target: { value: "not recorded" } });
    expect(within(list).queryByRole("link")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Clear filter" }));
    expect(q).toHaveValue("");
    expect(within(list).getAllByRole("listitem")).toHaveLength(3);
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("only enables compare when the two IDs differ but share a project identity", async () => {
    const fetch = stubFetch(() => ({ status: 200, body: rows }));
    render(<MemoryRouter><Comparison /></MemoryRouter>);
    const [first, later] = await screen.findAllByRole("combobox");
    expect(first).toHaveAccessibleName("Baseline assessment");
    expect(later).toHaveAccessibleName("Later assessment");
    fireEvent.change(first, { target: { value: "first" } });
    fireEvent.change(later, { target: { value: "first" } });
    expect(screen.getByRole("button", { name: /Compare/ })).toBeDisabled();
    expect(screen.getByText("Choose two different assessments.")).toBeInTheDocument();
    fireEvent.change(later, { target: { value: "other" } });
    expect(screen.getByRole("button", { name: /Compare/ })).toBeDisabled();
    expect(screen.getByText(/These are different projects/)).toBeInTheDocument();
    fireEvent.change(later, { target: { value: "next" } });
    expect(screen.getByRole("link", { name: /Compare/ })).toHaveAttribute("href", "/compare?a=first&b=next");
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("does not display a late error from a previously selected pair", async () => {
    let finish!: (reply: { status: number; body: unknown }) => void;
    const slow = new Promise<{ status: number; body: unknown }>((resolve) => { finish = resolve; });
    stubFetch((url) => url.includes("/compare?")
      ? slow : { status: 200, body: rows });
    render(<MemoryRouter initialEntries={["/compare?a=first&b=next"]}>
      <Link to="/compare">Choose again</Link>
      <Comparison />
    </MemoryRouter>);
    expect(screen.getByText("Comparing assessments…")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("link", { name: "Choose again" }));
    expect(await screen.findAllByRole("combobox")).toHaveLength(2);
    await act(async () => { finish({ status: 500, body: { detail: "old request failed" } }); await slow; });
    expect(screen.queryByText(/old request failed/)).toBeNull();
    expect(screen.getAllByRole("combobox")).toHaveLength(2);
  });

  it("never renders backend text from a failed token exchange", async () => {
    const token = "vulnora_test_private_string";
    stubFetch(() => ({ status: 500, body: { detail: token } }));
    render(<LoginPage sessionExpired={false} onLoggedIn={() => { throw new Error("Unexpected login"); }} />);
    fireEvent.change(screen.getByLabelText("Server token"), { target: { value: token } });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not log in.");
    expect(document.body.textContent).not.toContain(token);
  });

  it("keeps live server details visible when stored assessment counts fail", async () => {
    stubFetch((url) => url === "/api/health"
      ? { status: 200, body: { version: "0.13", status: "ok", mode: "local" } }
      : { status: 503, body: { detail: "Local data unavailable" } });
    render(<MemoryRouter><Settings /></MemoryRouter>);
    expect(await within(screen.getByRole("region", { name: "Server" })).findByText("0.13")).toBeInTheDocument();
    expect(await within(screen.getByRole("region", { name: "Stored data" })).findByRole("alert")).toHaveTextContent("Local data unavailable");
    const commands = screen.getByRole("region", { name: "Scanner cache (CLI)" });
    expect(within(commands).getByText(/--clear-cache/)).toBeInTheDocument();
    expect(within(commands).queryByRole("button")).toBeNull();
  });
});
