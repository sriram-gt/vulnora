import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  test: {
    // jsdom: component tests render in a DOM; node would not do.
    environment: "jsdom",
    setupFiles: ["./src/test/setup.ts"],
    // The dashboard talks to the backend through fetch; tests stub
    // fetch per test, so no real network ever leaves the process.
    include: ["src/**/*.{test,spec}.{ts,tsx}"],
  },
});
