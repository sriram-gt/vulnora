import { useCallback, useEffect, useRef, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import AppHeader, { workspaceTitle } from "./components/AppHeader";
import LoginPage from "./components/LoginPage";
import { ErrorState, LoadingState } from "./components/States";
import { ApiError, api, onAuthEvent } from "./api";
import Dashboard from "./pages/Dashboard";
import Findings from "./pages/Findings";
import Assessments from "./pages/Assessments";
import AssessmentDetail from "./pages/AssessmentDetail";
import FindingDetail from "./pages/FindingDetail";
import Comparison from "./pages/Comparison";
import Reports from "./pages/Reports";
import Scans from "./pages/Scans";
import WebsiteAudit from "./pages/WebsiteAudit";
import Settings from "./pages/Settings";

/** The rail and mobile disclosure share navigation links. Route changes
 * focus the content landmark after render; hash-only changes remain native.
 *
 * Auth gate: before any page renders, the shell probes the backend.
 * A protected call (GET /api/security-status) succeeding means the
 * session cookie is live; a 401 means "show the login screen"
 * (first run, or a session that expired — 12 h, logout, rotation,
 * or server restart); an unreachable backend means an honest error
 * screen, never a login form that cannot possibly succeed. The
 * router location is never changed by the gate, so after login (or
 * re-login after expiry) the user lands back on the page they were
 * on. A 401 from any page's own API call also re-shows login, via
 * the api.ts session-expiry notification. */
type AuthState = "checking" | "authed" | "login" | "unreachable";

export function Shell() {
  const { pathname } = useLocation();
  const main = useRef<HTMLElement>(null);
  const previousPath = useRef(pathname);
  useEffect(() => {
    document.title = `${workspaceTitle(pathname)} · Vulnora`;
    if (previousPath.current !== pathname) {
      previousPath.current = pathname;
      main.current?.focus();
    }
  }, [pathname]);
  const [auth, setAuth] = useState<AuthState>("checking");
  const [sessionExpired, setSessionExpired] = useState(false);
  const [unreachableError, setUnreachableError] = useState("");
  // Current auth state for the session-expiry listener (which is
  // registered once): only an expiry while authed re-shows login
  // with the "session expired" wording.
  const authRef = useRef<AuthState>("checking");
  useEffect(() => {
    authRef.current = auth;
  }, [auth]);

  const probe = useCallback(async () => {
    setAuth("checking");
    setUnreachableError("");
    try {
      // Public first: if the backend is down this fails with status
      // 0 and the distinction (unreachable vs unauthenticated) is
      // honest. Then the protected probe decides login vs authed.
      await api.authStatus();
      await api.securityStatus();
      setSessionExpired(false);
      setAuth("authed");
    } catch (e) {
      if (e instanceof ApiError && e.status === 0) {
        setUnreachableError(e.message);
        setAuth("unreachable");
      } else if (e instanceof ApiError && e.status === 401) {
        setAuth("login");
      } else {
        // Any other failure of the probe (e.g. a 500 from the
        // status endpoint) is not an auth verdict: show login only
        // on 401; otherwise treat as unreachable so the user gets
        // the real error instead of a login that cannot help.
        setUnreachableError(String(e));
        setAuth("unreachable");
      }
    }
  }, []);

  useEffect(() => {
    void probe();
  }, [probe]);

  useEffect(() => {
    // A 401 from any page's own API call (session expired mid-use)
    // re-shows login, preserving the current route. The gate's own
    // probe must NOT flip the wording: while checking, a 401 is a
    // first-run login, not an expiry — only a session that dies
    // while the user is authed counts as expired.
    return onAuthEvent((event) => {
      if (event === "session-expired" && authRef.current === "authed") {
        setSessionExpired(true);
        setAuth("login");
      }
    });
  }, []);

  async function logout() {
    await api.logout();
    setSessionExpired(false);
    setAuth("login");
  }

  return (
    <div className="vn-workspace min-h-screen bg-void text-ink-body">
      <a href="#main-content" className="vn-skip-link">Skip to main content</a>
      <AppHeader onLogout={auth === "authed" ? logout : undefined} />
      <main id="main-content" tabIndex={-1} ref={main}>
        {auth === "checking" && (
          <div className="vn-page"><LoadingState label="Checking session…" /></div>
        )}
        {auth === "unreachable" && (
          <div className="vn-page">
            <ErrorState message={unreachableError || "Could not reach the backend."} onRetry={() => void probe()} />
          </div>
        )}
        {auth === "login" && (
          <LoginPage
            sessionExpired={sessionExpired}
            onLoggedIn={() => {
              setSessionExpired(false);
              setAuth("authed");
            }}
          />
        )}
        {auth === "authed" && (
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/findings" element={<Findings />} />
            <Route path="/assessments" element={<Assessments />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="/compare" element={<Comparison />} />
            <Route path="/scans" element={<Scans />} />
            <Route path="/scans/:jobId" element={<Scans />} />
            <Route path="/website-audits" element={<WebsiteAudit />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="/assessments/:id" element={<AssessmentDetail />} />
            <Route path="/assessments/:aid/findings/:fid" element={<FindingDetail />} />
            {/* The old /projects page folded into Assessments. */}
            <Route path="/projects" element={<Navigate to="/assessments" replace />} />
            <Route path="*" element={<div className="vn-page"><h1 className="vn-page-title">Page not found</h1><p className="vn-lede mt-3">Choose a page from the workspace navigation.</p></div>} />
          </Routes>
        )}
      </main>
    </div>
  );
}
