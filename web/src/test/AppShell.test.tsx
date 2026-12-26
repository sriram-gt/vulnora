import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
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
    expect(screen.getByRole("link", { name: "Overview" }).className).toMatch(/font-semibold/);
    // Overview with no assessments shows the honest empty state.
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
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
