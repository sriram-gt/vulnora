import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Shell } from "../App";
import { stubFetch } from "./helpers";
// The stylesheet itself is the subject for the CSS-level checks:
// Tailwind v4 tokens + the focus / reduced-motion rules live here.
// Read from disk: Vitest stubs `?raw` CSS imports to "".
// No @types/node in this project — the two ignores below keep
// `tsc -b` green without adding a dependency for one test file.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
declare const process: { cwd(): string };
// @ts-ignore node builtin (no @types/node installed)
import fs from "node:fs";
// @ts-ignore node builtin (no @types/node installed)
import path from "node:path";
const css = fs.readFileSync(path.join(process.cwd(), "src/index.css"), "utf-8");

afterEach(() => {
  vi.unstubAllGlobals();
});

/** WCAG relative luminance / contrast, per the WCAG 2.1 formula. */
function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const f = (c: number) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}
function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

describe("accessibility — Phase 8 Milestone 9", () => {
  it("the shell has a skip link targeting the main landmark", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    const { container } = render(
      <MemoryRouter initialEntries={["/"]}>
        <Shell />
      </MemoryRouter>
    );
    const skip = screen.getByRole("link", { name: "Skip to main content" });
    expect(skip.getAttribute("href")).toBe("#main-content");
    const main = container.querySelector("main#main-content");
    expect(main).not.toBeNull();
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
  });

  it("no interactive element is hidden from assistive technology", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    const { container } = render(
      <MemoryRouter initialEntries={["/"]}>
        <Shell />
      </MemoryRouter>
    );
    // aria-hidden is allowed on decorative content only (the loading
    // pulse dot); it must never sit on a link, button, input or select.
    const hidden = container.querySelectorAll('[aria-hidden="true"]');
    for (const el of hidden) {
      expect(el.closest("a, button, input, select, textarea")).toBeNull();
      expect(el.tagName).not.toMatch(/^(A|BUTTON|INPUT|SELECT|TEXTAREA)$/);
    }
    // The nav is labelled and every nav link is reachable by name.
    expect(screen.getByRole("navigation", { name: "Main" })).toBeInTheDocument();
  });

  it("the stylesheet defines a visible focus indicator", () => {
    expect(css).toMatch(/:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--color-primary\)/);
    expect(css).toMatch(/\.vn-skip-link/);
  });

  it("the stylesheet honours prefers-reduced-motion", () => {
    expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\)/);
    expect(css).toMatch(/animation-duration:\s*0\.01ms/);
    expect(css).toMatch(/transition-duration:\s*0\.01ms/);
  });

  it("severity, status and body text all meet WCAG AA (4.5:1) on the dark surfaces", () => {
    // Token values, copied from the @theme block in index.css
    // (redesign palette: #050609 / #101725 / #141C2B surfaces).
    const surfaces = { void: "#050609", surface: "#101725", surface2: "#141c2b" };
    const text = {
      critical: "#f87171",
      high: "#fb923c",
      medium: "#fde047",
      low: "#60a5fa",
      info: "#94a3b8",
      ok: "#34d399",
      warn: "#fcd34d",
      primary: "#42b9ff",
      secondary: "#9270ff",
      riskCritical: "#c084fc",
      riskLow: "#7fa3c7",
      body: "#a1aabd",
      muted: "#78849a",
      ink: "#f4f6fc",
    };
    for (const [bgName, bg] of Object.entries(surfaces)) {
      for (const [name, fg] of Object.entries(text)) {
        expect(
          contrast(fg, bg),
          `${name} (${fg}) on ${bgName} (${bg})`
        ).toBeGreaterThanOrEqual(4.5);
      }
    }
    // The old muted grey (#64748b, slate-500) fails AA on every dark
    // surface — it must not be a text colour in this system.
    for (const bg of Object.values(surfaces)) {
      expect(contrast("#64748b", bg)).toBeLessThan(4.5);
    }
    expect(css).not.toMatch(/text-slate-500/);
  });

  it("the design tokens are defined in the stylesheet", () => {
    for (const token of [
      "--color-void",
      "--color-surface",
      "--color-primary",
      "--color-secondary",
      "--color-sev-critical",
      "--color-sev-high",
      "--color-sev-medium",
      "--color-sev-low",
      "--font-mono",
      "--radius-card",
    ]) {
      expect(css).toContain(token);
    }
  });
});
