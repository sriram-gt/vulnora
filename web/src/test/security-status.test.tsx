import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { PartialBanner } from "../components/ScannerBadge";
import { ScannerCoverage } from "../components/ScannerCoverage";
import { SecurityConfiguration, SecurityStatusBanner } from "../components/SecurityStatus";
import Settings from "../pages/Settings";
import Scans from "../pages/Scans";
import { stubFetch } from "./helpers";
import type { SecurityStatus } from "../api";

afterEach(() => {
  vi.unstubAllGlobals();
});

function securityStatus(overrides: Partial<SecurityStatus> = {}): SecurityStatus {
  return {
    auth_configured: true,
    scan_roots: ["/home/user/workspace"],
    scan_roots_env_set: true,
    scan_roots_error: null,
    sandbox: {
      available: true, bwrap: "/usr/bin/bwrap", seccomp_available: true,
      reason: "", detail: "sandbox probe passed", unsafe_mode: false, checks: {},
    },
    integrity: {
      manifest_present: true,
      scanners: {
        gitleaks: { status: "verified", version: "8.30.1" },
        trivy: { status: "verified", version: "0.76.2" },
        "osv-scanner": { status: "verified", version: "2.7.1" },
        semgrep: { status: "verified", version: "1.79.0" },
      },
    },
    osv: { offline_db_present: false, cache_root: "/home/user/.cache" },
    trivy: { db_present: true, cache_dir: "/home/user/.cache/trivy" },
    ...overrides,
  };
}

describe("SecurityStatusBanner (Phase 9 §10)", () => {
  it("shows the sandbox as active and says OSV is unavailable because its DBs are not cached", async () => {
    stubFetch((url) => {
      if (url === "/api/security-status") return { status: 200, body: securityStatus() };
      return { status: 404, body: { error: "not found" } };
    });
    render(<SecurityStatusBanner />);
    expect(await screen.findByText("Scanner isolation active")).toBeInTheDocument();
    expect(screen.getByText(/Bubblewrap sandbox: scanners run as nobody/)).toBeInTheDocument();
    expect(screen.getByText(/OSV-Scanner is unavailable on this host: no offline vulnerability DBs are cached/)).toBeInTheDocument();
    // The stale wording must be gone.
    expect(screen.queryByText(/is NOT implemented/)).not.toBeInTheDocument();
  });

  it("shows an unavailable sandbox with the probe reason", async () => {
    const body = securityStatus({
      sandbox: { available: false, bwrap: null, seccomp_available: false, reason: "bwrap not found", detail: "bubblewrap (bwrap) is not installed", unsafe_mode: false, checks: {} },
    });
    stubFetch(() => ({ status: 200, body }));
    render(<SecurityStatusBanner />);
    expect(await screen.findByText("Scanner isolation unavailable")).toBeInTheDocument();
    expect(screen.getByText(/bwrap not found/)).toBeInTheDocument();
    expect(screen.getByText(/never silently unsandboxed/)).toBeInTheDocument();
  });

  it("calls out unsafe mode as a danger, not as active isolation", async () => {
    const body = securityStatus({
      sandbox: { available: true, bwrap: "/usr/bin/bwrap", seccomp_available: true, reason: "", detail: "", unsafe_mode: true, checks: {} },
    });
    stubFetch(() => ({ status: 200, body }));
    render(<SecurityStatusBanner />);
    expect(await screen.findByText(/Unsafe mode — scanners are NOT isolated/)).toBeInTheDocument();
    expect(screen.queryByText("Scanner isolation active")).not.toBeInTheDocument();
  });

  it("degrades honestly when the status endpoint fails", async () => {
    stubFetch(() => ({ status: 500, body: { error: "boom" } }));
    render(<SecurityStatusBanner />);
    expect(await screen.findByText(/Security status unavailable/)).toBeInTheDocument();
  });

  it("names scanners whose integrity state is not verified", async () => {
    const body = securityStatus({
      integrity: {
        manifest_present: true,
        scanners: {
          gitleaks: { status: "verified", version: "8.30.1" },
          trivy: { status: "mismatch", version: "0.76.2" },
        },
      },
    });
    stubFetch(() => ({ status: 200, body }));
    render(<SecurityStatusBanner />);
    expect(await screen.findByText(/Integrity check failed for: trivy \(mismatch\)/)).toBeInTheDocument();
  });
});

describe("SecurityConfiguration (Settings)", () => {
  it("renders auth, scan roots, sandbox, integrity and offline-DB state from the backend", async () => {
    stubFetch((url) => {
      if (url === "/api/health") return { status: 200, body: { status: "ok", version: "0.1.0", mode: "local-prototype" } };
      if (url === "/api/assessments") return { status: 200, body: [] };
      if (url === "/api/security-status") return { status: 200, body: securityStatus() };
      return { status: 404, body: { error: "not found" } };
    });
    render(<MemoryRouter><Settings /></MemoryRouter>);
    expect(await screen.findByText("Security configuration")).toBeInTheDocument();
    expect(screen.getByText(/Configured — every data route requires a session/)).toBeInTheDocument();
    expect(screen.getByText(/\/home\/user\/workspace/)).toBeInTheDocument();
    expect(screen.getByText(/gitleaks 8\.30\.1/)).toBeInTheDocument();
    expect(screen.getByText(/trivy 0\.76\.2/)).toBeInTheDocument();
    expect(screen.getAllByText("verified").length).toBeGreaterThanOrEqual(4);
    expect(screen.getByText(/Not cached — OSV-Scanner is unavailable/)).toBeInTheDocument();
    expect(screen.getByText(/Cached — Trivy runs offline/)).toBeInTheDocument();
    // The stale claims must be gone.
    expect(screen.queryByText(/There is no authentication/)).not.toBeInTheDocument();
    expect(screen.queryByText(/is NOT implemented/)).not.toBeInTheDocument();
  });

  it("renders the component standalone with a misconfigured scan-roots error", async () => {
    const body = securityStatus({ scan_roots: [], scan_roots_env_set: true, scan_roots_error: "scan root '/nope' is not an existing directory" });
    stubFetch(() => ({ status: 200, body }));
    render(<SecurityConfiguration />);
    expect(await screen.findByText(/Misconfigured: scan root '\/nope' is not an existing directory/)).toBeInTheDocument();
  });
});

describe("partial / integrity rendering from scanner data", () => {
  it("the PARTIAL banner names the OSV offline-DB reason", () => {
    render(
      <PartialBanner incompleteScanners={["osv-scanner"]} context="latest assessment" osvUnavailable />
    );
    expect(screen.getByText(/PARTIAL — incomplete coverage/)).toBeInTheDocument();
    expect(screen.getByText(/OSV-Scanner specifically did not run because no offline vulnerability DBs are cached/)).toBeInTheDocument();
  });

  it("scanner coverage calls out an integrity-gate refusal as not-executed", () => {
    render(
      <ScannerCoverage
        details={{
          trivy: { status: "unavailable", detail: "integrity check failed: trivy checksum mismatch: expected …, got …; the binary at this path is not the pinned release — it will not be executed", duration_s: 0.01, report_bytes: 0, retries: 0, findings: 0, cached: false, cache_status: "miss", cache_key: "00", scoped: false },
        }}
      />
    );
    expect(screen.getByText(/Integrity failure — scanner was not executed:/)).toBeInTheDocument();
    expect(screen.getByText(/checksum mismatch/)).toBeInTheDocument();
  });
});

describe("Scans page scan-root errors (Phase 9 §6)", () => {
  it("a rejected path shows the server's reason plus the allowed roots", async () => {
    stubFetch((url, init) => {
      if (url === "/api/security-status") return { status: 200, body: securityStatus() };
      if (url === "/api/scan-jobs") return { status: 200, body: [] };
      if (url === "/api/scans" && init?.method === "POST") {
        return { status: 400, body: { detail: "scan target outside allowed roots" } };
      }
      return { status: 404, body: { error: "not found" } };
    });
    render(
      <MemoryRouter initialEntries={["/scans"]}>
        <Scans />
      </MemoryRouter>
    );
    expect(await screen.findByText(/Allowed scan roots:/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Project path to scan"), { target: { value: "/etc" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan project" }));
    expect(await screen.findByText(/Scan target rejected: scan target outside allowed roots\./)).toBeInTheDocument();
    expect(screen.getByText(/Allowed scan roots: \/home\/user\/workspace\./)).toBeInTheDocument();
  });
});
