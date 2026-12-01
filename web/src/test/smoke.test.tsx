import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";

describe("test harness smoke test", () => {
  it("renders in jsdom", () => {
    render(<div>Vulnora harness OK</div>);
    expect(screen.getByText("Vulnora harness OK")).toBeInTheDocument();
  });
});
