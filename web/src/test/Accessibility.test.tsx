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

/** WCAG relative luminance and contrast for opaque sRGB color tokens. */
function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const f = (c: number) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
}
function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

// Read the actual production palette. A copied test palette can pass while a
// production token has become illegible. Fail loudly for an absent/non-hex
// value rather than accidentally interpreting an unsupported color as black.
function color(name: string): string {
  const match = css.match(new RegExp(`--color-${name}:\\s*(#[0-9a-f]{6})\\s*;`, "i"));
  if (!match) throw new Error(`Missing opaque sRGB token: --color-${name}`);
  return match[1];
}

const surfaces = ["void", "abyss", "surface", "surface-2", "surface-3"];

function checkContrast(foreground: string, background: string, minimum: number) {
  expect(contrast(color(foreground), color(background)), `${foreground} on ${background}`)
    .toBeGreaterThanOrEqual(minimum);
}

describe("workspace accessibility", () => {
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
    // A decorative icon can be hidden inside a named button. What must
    // not be hidden is the interactive control itself (or an ancestor).
    const controls = container.querySelectorAll("a[href], button, input, select, textarea");
    for (const control of controls) {
      expect(control.closest('[aria-hidden="true"]')).toBeNull();
    }
    // The nav is labelled and every nav link is reachable by name.
    expect(screen.getByRole("navigation", { name: "Main" })).toBeInTheDocument();
  });

  it("the stylesheet defines a visible focus indicator", () => {
    expect(css).toMatch(/:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--color-focus\)/);
    expect(css).toMatch(/\.vn-skip-link/);
  });

  it("the stylesheet honours prefers-reduced-motion", () => {
    expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\)/);
    expect(css).toMatch(/animation-duration:\s*0\.01ms/);
    expect(css).toMatch(/transition-duration:\s*0\.01ms/);
  });

  it("text and semantic labels meet normal-text AA on each workspace surface", () => {
    const foregrounds = [
      "ink", "ink-body", "ink-muted", "primary", "primary-bright", "secondary",
      "ok", "warn", "danger", "sev-critical", "sev-high", "sev-medium", "sev-low", "sev-info",
      "risk-critical", "risk-high", "risk-medium", "risk-low", "risk-minimal", "risk-unassessed",
    ];
    for (const background of surfaces) {
      for (const foreground of foregrounds) checkContrast(foreground, background, 4.5);
    }
  });

  it("filled actions retain readable text in default and hover states", () => {
    for (const background of ["action", "action-hover"]) {
      checkContrast("action-ink", background, 4.5);
    }
  });

  it("focus indicators and control edges contrast against adjacent surfaces", () => {
    for (const background of surfaces) {
      for (const foreground of ["focus", "control-line", "action-edge"]) {
        checkContrast(foreground, background, 3);
      }
    }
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
