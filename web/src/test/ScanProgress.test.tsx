import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import Scans from "../pages/Scans";
import type { ScanJob } from "../api";
import { stubFetch } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
});

const JOB_ID = "aabbccddeeff";

function scanner(name: string, status: ScanJob["scanners"][number]["status"], extra: Partial<ScanJob["scanners"][number]> = {}) {
  return { name, status, detail: null, duration_s: null, findings: null, cached: false, cache_status: null, scoped: false, ...extra };
}

function job(overrides: Partial<ScanJob>): ScanJob {
  return {
    id: JOB_ID, status: "running", stage: "scanning", project_name: "vuln",
    path: "/tmp/vuln", assessment_id: null, summary: null, scanner_status: {},
    partial: false, incomplete_scanners: [], scanners: [], error: null,
    created_at: "2026-12-01T10:00:00+00:00", started_at: "2026-12-01T10:00:01+00:00",
    finished_at: null, duration_s: null, log: "", projection_sync: null,
    ...overrides,
  };
}

function renderScans(initialEntries: string[]) {
  return render(
    <MemoryRouter initialEntries={initialEntries}>
      <Routes>
        <Route path="/scans" element={<Scans />} />
        <Route path="/scans/:jobId" element={<Scans />} />
      </Routes>
    </MemoryRouter>
  );
}

describe("scan progress page", () => {
  it("shows live per-scanner progress, then PARTIAL with the failed scanner named", async () => {
    const running = job({
      scanners: [
        scanner("gitleaks", "ok", { findings: 2, duration_s: 0.5 }),
        scanner("semgrep", "pending"),
        scanner("trivy", "pending"),
        scanner("osv-scanner", "pending"),
        scanner("vulnora-check", "pending"),
      ],
    });
    const partial = job({
      status: "partial", stage: "done", partial: true,
      incomplete_scanners: ["trivy"], assessment_id: "112233445566",
      summary: { total: 1, by_severity: { critical: 0, high: 1, medium: 0, low: 0, info: 0 } },
      finished_at: "2026-12-01T10:00:30+00:00", duration_s: 29,
      scanners: [
        scanner("gitleaks", "ok", { findings: 2, duration_s: 0.5 }),
        scanner("semgrep", "ok", { findings: 0, duration_s: 1.2 }),
        scanner("trivy", "unavailable", { detail: "trivy binary not found", duration_s: 0.01, findings: 0 }),
        scanner("osv-scanner", "ok", { findings: 0, duration_s: 1.0 }),
        scanner("vulnora-check", "ok", { findings: 0, duration_s: 0.1 }),
      ],
    });
    // Hold the fixture in its running state until those assertions finish.
    // The UI still has to poll normally to receive the partial result.
    let finished = false;
    stubFetch((url) => {
      if (url === "/api/scan-jobs") return { status: 200, body: [] };
      if (url === `/api/scan-jobs/${JOB_ID}`) {
        return { status: 200, body: finished ? partial : running };
      }
      return { status: 404, body: { error: "not found" } };
    });
    renderScans([`/scans/${JOB_ID}`]);

    // While running: the stage checklist shows Scanning, one scanner
    // is ok and the rest are honestly pending — never all-ok up front.
    expect(await screen.findByText("Scanners")).toBeInTheDocument();
    expect(screen.getByText("Scanning…")).toBeInTheDocument();
    expect(screen.getAllByText("Waiting for a result — not a claim it is running.")).toHaveLength(4);
    expect(screen.getByText("gitleaks")).toBeInTheDocument();

    finished = true;
    // After the next poll the job is partial: PARTIAL banner names
    // trivy, trivy is shown unavailable (never ok), and the
    // assessment link is shown.
    expect(await screen.findByText(/PARTIAL — incomplete coverage/, {}, { timeout: 5000 })).toBeInTheDocument();
    expect(screen.getByText("trivy binary not found")).toBeInTheDocument();
    expect(screen.getByText("unavailable")).toBeInTheDocument();
    expect(screen.getByText("112233445566 →")).toBeInTheDocument();
    expect(screen.getByText("Scan finished with incomplete coverage.")).toBeInTheDocument();
  }, 10000);

  it("shows a failed job with its error and no phantom assessment", async () => {
    const failed = job({
      status: "failed", stage: "failed",
      error: "scan failed: error: unusable scan environment: no temp dir",
      finished_at: "2026-12-01T10:00:05+00:00", duration_s: 4,
    });
    stubFetch((url) => {
      if (url === "/api/scan-jobs") return { status: 200, body: [] };
      if (url === `/api/scan-jobs/${JOB_ID}`) return { status: 200, body: failed };
      return { status: 404, body: { error: "not found" } };
    });
    renderScans([`/scans/${JOB_ID}`]);
    expect(await screen.findByText("Scan failed")).toBeInTheDocument();
    expect(screen.getByText("scan failed: error: unusable scan environment: no temp dir")).toBeInTheDocument();
    expect(screen.getByText(/No assessment was produced/)).toBeInTheDocument();
    expect(screen.queryByText(/Assessment/)).not.toBeInTheDocument();
  });

  it("shows a 409 with a link to the already-running scan", async () => {
    stubFetch((url, init) => {
      if (url === "/api/scan-jobs") return { status: 200, body: [] };
      if (url === "/api/scans" && init?.method === "POST") {
        return { status: 409, body: { error: "scan_already_running", detail: "a scan is already running (job 001122334455)", job_id: "001122334455" } };
      }
      return { status: 404, body: { error: "not found" } };
    });
    renderScans(["/scans"]);
    fireEvent.change(screen.getByLabelText("Project path to scan"), { target: { value: "/tmp/other" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan project" }));
    expect(await screen.findByText("A scan is already running — only one scan runs at a time.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "View the running scan →" })).toHaveAttribute("href", "/scans/001122334455");
  });

  it("lists recent jobs and shows an honest empty state when there are none", async () => {
    stubFetch(() => ({ status: 200, body: [] }));
    renderScans(["/scans"]);
    expect(await screen.findByText("No scans yet")).toBeInTheDocument();
    expect(screen.getByText(/Jobs are kept in memory only/)).toBeInTheDocument();
  });
});

it("validates an empty submitted path without starting a scan", async () => {
  const mock = stubFetch((url) => url === "/api/scan-jobs"
    ? { status: 200, body: [] } : { status: 404, body: {} });
  renderScans(["/scans"]);
  const path = screen.getByLabelText("Project path to scan");
  expect(path).toHaveAccessibleDescription("Use a local repository path, not a website URL.");
  fireEvent.change(path, { target: { value: "  " } });
  fireEvent.submit(path.closest("form")!);
  expect(await screen.findByText("Enter a local project path to scan.")).toBeInTheDocument();
  expect(mock.mock.calls.some(([url, init]) => url === "/api/scans" && init?.method === "POST")).toBe(false);
});
