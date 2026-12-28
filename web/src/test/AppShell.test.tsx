import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Shell } from "../App";
import { stubFetch, stubFetchDown } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
});

function renderShell(initialEntries: string[] = ["/"]) {
  return render(
    <MemoryRouter initialEntries={initialEntries}>
      <Shell />
    </MemoryRouter>
  );
}

describe("app shell / navigation", () => {
  it("renders all nav items and marks Overview active on /", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    renderShell(["/"]);
    for (const label of ["Overview", "Findings", "Assessments", "Reports", "Scans", "Website audit", "Settings"]) {
      expect(screen.getByRole("link", { name: label })).toBeInTheDocument();
    }
    expect(screen.getByRole("link", { name: "Overview" })).toHaveAttribute("aria-current", "page");
    // Overview with no assessments shows the honest empty state.
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
  });

  it("closes the menu on Escape and returns focus to its trigger", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    renderShell();
    const toggle = screen.getByRole("button", { name: "Open navigation" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    screen.getByRole("link", { name: "Reports" }).focus();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(toggle).toHaveFocus();
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
  });

  it("focuses main after a navigation and announces the new page in the title", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    renderShell();
    await screen.findByText("No assessments yet");
    fireEvent.click(screen.getByRole("button", { name: "Open navigation" }));
    fireEvent.click(screen.getByRole("link", { name: "Reports" }));
    expect(await screen.findByRole("heading", { name: "Reports" })).toBeInTheDocument();
    expect(document.title).toBe("Reports · Vulnora");
    expect(screen.getByRole("main")).toHaveFocus();
    expect(screen.getByRole("button", { name: "Open navigation" })).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("link", { name: "Reports" })).toHaveAttribute("aria-current", "page");
  });

  it("the Reports nav item opens a real Reports page, not a placeholder", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    renderShell(["/reports"]);
    expect(await screen.findByRole("heading", { name: "Reports" })).toBeInTheDocument();
    // The empty state renders after the page's async fetch resolves;
    // asserting synchronously races that fetch (flaky under load).
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
  });

  it("shows an error state, not a blank page, when the backend is down", async () => {
    stubFetchDown();
    renderShell(["/"]);
    expect(await screen.findByText("Could not load data")).toBeInTheDocument();
    expect(screen.getByText(/Could not reach the backend/)).toBeInTheDocument();
  });

  it("redirects the old /projects route to /assessments", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    renderShell(["/projects"]);
    expect(await screen.findByRole("heading", { name: "Assessments" })).toBeInTheDocument();
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
  });
});
