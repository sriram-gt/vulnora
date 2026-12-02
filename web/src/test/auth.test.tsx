import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { Shell } from "../App";
import LoginPage from "../components/LoginPage";
import { ApiError, api, clearCsrfToken, getCsrfToken, isSessionExpiredError, onAuthEvent } from "../api";
import { stubFetch, stubFetchDown } from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
  clearCsrfToken();
});

const SECURITY_OK = {
  auth_configured: true,
  scan_roots: ["/home/user/workspace"],
  scan_roots_env_set: true,
  scan_roots_error: null,
  sandbox: { available: true, bwrap: "/usr/bin/bwrap", seccomp_available: true, reason: "", detail: "sandbox probe passed", unsafe_mode: false, checks: {} },
  integrity: { manifest_present: true, scanners: { gitleaks: { status: "verified", version: "8.30.1" } } },
  osv: { offline_db_present: false, cache_root: "/home/user/.cache" },
  trivy: { db_present: true, cache_dir: "/home/user/.cache/trivy" },
};

describe("auth API client (Phase 9 §5)", () => {
  it("login stores the CSRF token in memory and sends it on state-changing requests", async () => {
    const mock = stubFetch((url, init) => {
      if (url === "/api/auth/login") return { status: 200, body: { csrf_token: "csrf-abc", expires_at: "2026-12-02T00:00:00+00:00" } };
      if (url === "/api/assessments/aabbccddeeff/findings/0123456789abcdef/remediation-state") {
        return { status: 200, body: { assessment_id: "aabbccddeeff", finding_id: "0123456789abcdef", remediation_state: "in_progress", remediation_state_updated_at: null, project_id: "00" } };
      }
      return { status: 404, body: { error: "not found" } };
    });
    await api.login("vulnora_test_token");
    expect(getCsrfToken()).toBe("csrf-abc");
    await api.updateRemediationState("aabbccddeeff", "0123456789abcdef", "in_progress");
    const patchCall = mock.mock.calls.find((c) => String(c[0]).includes("remediation-state"));
    expect(patchCall).toBeDefined();
    expect((patchCall![1] as RequestInit).credentials).toBe("include");
    expect(((patchCall![1] as RequestInit).headers as Record<string, string>)["X-Vulnora-CSRF"]).toBe("csrf-abc");
  });

  it("GETs send the session cookie (credentials: include)", async () => {
    const mock = stubFetch(() => ({ status: 200, body: [] }));
    await api.assessments();
    expect((mock.mock.calls[0][1] as RequestInit).credentials).toBe("include");
  });

  it("a 401 session-expired response notifies subscribers and clears the CSRF token", async () => {
    stubFetch((url) => {
      if (url === "/api/auth/login") return { status: 200, body: { csrf_token: "csrf-abc", expires_at: "2026-12-02T00:00:00+00:00" } };
      return { status: 401, body: { detail: "session invalid or expired; log in again" } };
    });
    await api.login("vulnora_test_token");
    expect(getCsrfToken()).toBe("csrf-abc");
    const seen: string[] = [];
    const unsubscribe = onAuthEvent((e) => seen.push(e));
    let caught: unknown;
    try {
      await api.assessments();
    } catch (e) {
      caught = e;
    }
    unsubscribe();
    expect(caught).toBeInstanceOf(ApiError);
    expect(isSessionExpiredError(caught)).toBe(true);
    expect(seen).toEqual(["session-expired"]);
    expect(getCsrfToken()).toBeNull();
  });

  it("a 401 from login itself is a wrong token, not a session expiry", async () => {
    stubFetch(() => ({ status: 401, body: { detail: "invalid or expired token" } }));
    const seen: string[] = [];
    const unsubscribe = onAuthEvent((e) => seen.push(e));
    let caught: unknown;
    try {
      await api.login("vulnora_wrong");
    } catch (e) {
      caught = e;
    }
    unsubscribe();
    expect(caught).toBeInstanceOf(ApiError);
    expect(isSessionExpiredError(caught)).toBe(false);
    expect(seen).toEqual([]);
  });

  it("logout clears the in-memory CSRF token even when the session is already dead", async () => {
    stubFetch((url) => {
      if (url === "/api/auth/login") return { status: 200, body: { csrf_token: "csrf-abc", expires_at: "2026-12-02T00:00:00+00:00" } };
      return { status: 401, body: { detail: "session invalid or expired; log in again" } };
    });
    await api.login("vulnora_test_token");
    await api.logout();
    expect(getCsrfToken()).toBeNull();
  });
});

describe("login page", () => {
  function stubLogin(status: number, body: unknown) {
    return stubFetch((url) => {
      if (url === "/api/auth/login") return { status, body };
      return { status: 404, body: { error: "not found" } };
    });
  }

  it("wrong token shows a clear error and never echoes the token", async () => {
    const wrong = "vulnora_WRONGTOKEN123";
    stubLogin(401, { detail: "invalid or expired token" });
    let loggedIn = false;
    render(<LoginPage sessionExpired={false} onLoggedIn={() => { loggedIn = true; }} />);
    fireEvent.change(screen.getByLabelText("Server token"), { target: { value: wrong } });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect(await screen.findByText(/That token was not accepted/)).toBeInTheDocument();
    expect(loggedIn).toBe(false);
    // The submitted token must not appear anywhere on the page.
    expect(document.body.textContent).not.toContain(wrong);
  });

  it("rate limiting (429) tells the user to wait 60 seconds", async () => {
    stubLogin(429, { error: "too_many_login_attempts", detail: "too many failed logins; try again later" });
    render(<LoginPage sessionExpired={false} onLoggedIn={() => { /* not reached */ }} />);
    fireEvent.change(screen.getByLabelText("Server token"), { target: { value: "vulnora_x" } });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect(await screen.findByText(/Too many failed logins/)).toBeInTheDocument();
    expect(screen.getByText(/Wait 60 seconds/)).toBeInTheDocument();
  });

  it("an unreachable backend is reported as unreachable, not as a wrong token", async () => {
    stubFetchDown();
    render(<LoginPage sessionExpired={false} onLoggedIn={() => { /* not reached */ }} />);
    fireEvent.change(screen.getByLabelText("Server token"), { target: { value: "vulnora_x" } });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    expect(await screen.findByText(/Could not reach the backend/)).toBeInTheDocument();
  });

  it("session expiry shows the re-authentication wording", () => {
    stubFetch(() => ({ status: 200, body: {} }));
    render(<LoginPage sessionExpired onLoggedIn={() => { /* noop */ }} />);
    expect(screen.getByText("Your session expired")).toBeInTheDocument();
    expect(screen.getByText(/Log in again/)).toBeInTheDocument();
  });
});

describe("app shell auth gate", () => {
  it("shows login on a 401 probe and returns to the same page after login", async () => {
    let loggedIn = false;
    stubFetch((url, init) => {
      if (url === "/api/auth/status") return { status: 200, body: { auth_configured: true } };
      if (url === "/api/auth/login") {
        loggedIn = true;
        return { status: 200, body: { csrf_token: "csrf-1", expires_at: "2026-12-02T00:00:00+00:00" } };
      }
      if (url === "/api/security-status") {
        return loggedIn
          ? { status: 200, body: SECURITY_OK }
          : { status: 401, body: { detail: "session invalid or expired; log in again" } };
      }
      if (url === "/api/assessments") return { status: 200, body: [] };
      return { status: 404, body: { error: "not found" } };
    });
    render(
      <MemoryRouter initialEntries={["/"]}>
        <Shell />
      </MemoryRouter>
    );
    expect(await screen.findByText("Log in to Vulnora")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Server token"), { target: { value: "vulnora_test_token" } });
    fireEvent.click(screen.getByRole("button", { name: "Log in" }));
    // Same route (Overview) after login — the gate never navigated away.
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Overview" }).className).toMatch(/font-semibold/);
  });

  it("an unreachable backend shows the unreachable error, not a login form", async () => {
    stubFetchDown();
    render(
      <MemoryRouter initialEntries={["/"]}>
        <Shell />
      </MemoryRouter>
    );
    expect(await screen.findByText("Could not load data")).toBeInTheDocument();
    expect(screen.getByText(/Could not reach the backend/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Server token")).not.toBeInTheDocument();
  });

  it("logout returns to the login screen", async () => {
    stubFetch((url, init) => {
      if (url === "/api/auth/status") return { status: 200, body: { auth_configured: true } };
      if (url === "/api/security-status") return { status: 200, body: SECURITY_OK };
      if (url === "/api/assessments") return { status: 200, body: [] };
      if (url === "/api/auth/logout") return { status: 200, body: { logged_out: true } };
      return { status: 404, body: { error: "not found" } };
    });
    render(
      <MemoryRouter initialEntries={["/"]}>
        <Shell />
      </MemoryRouter>
    );
    expect(await screen.findByText("No assessments yet")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Log out" }));
    await waitFor(() => expect(screen.getByText("Log in to Vulnora")).toBeInTheDocument());
  });
});
