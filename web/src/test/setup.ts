import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// Testing Library's auto-cleanup only registers itself when the
// runner exposes a global afterEach; Vitest without `globals: true`
// does not, so register it explicitly — otherwise one test's DOM
// leaks into the next and assertions see stale elements.
afterEach(() => {
  cleanup();
});
