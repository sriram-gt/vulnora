import { useState } from "react";
import { ApiError, api } from "../api";

/** Login / first-run setup screen (Phase 9 §5/§10).
 *
 * The server prints its bearer token ONCE at startup (or the
 * operator sets VULNORA_API_TOKEN). The user pastes that token
 * here; POST /api/auth/login exchanges it for an HttpOnly session
 * cookie + an in-memory CSRF token (see api.ts). The token itself
 * is never stored in the browser — not in localStorage, not in a
 * cookie, nowhere — and is never echoed back in an error message.
 * A wrong token is a generic "not accepted" error; too many failed
 * logins is the server's 429 (60 s window). A failed login never
 * reveals whether a token is configured.
 *
 * Props: `sessionExpired` — the previous session died (12 h expiry,
 * logout elsewhere, rotation, or server restart), so the user is
 * re-authenticating on the page they were already on; `onLoggedIn`
 * — called after a successful login, when the shell re-shows the
 * page the user was on (the router location never changed). */
export default function LoginPage({
  sessionExpired,
  onLoggedIn,
}: {
  sessionExpired: boolean;
  onLoggedIn: () => void;
}) {
  const [token, setToken] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [rateLimited, setRateLimited] = useState(false);

  async function submit() {
    if (!token.trim()) {
      setError("Enter the server token.");
      return;
    }
    setSubmitting(true);
    setError("");
    setRateLimited(false);
    try {
      await api.login(token.trim());
      // The token has served its purpose: drop it from state at
      // once so it never lingers in the component after login.
      setToken("");
      onLoggedIn();
    } catch (e) {
      if (e instanceof ApiError && e.status === 429) {
        setRateLimited(true);
        setError("Too many failed logins — the server is rate-limiting login attempts. Wait 60 seconds and try again.");
      } else if (e instanceof ApiError && e.status === 401) {
        setError("That token was not accepted. Check the token the server printed once at startup and try again — if it was lost, restart the server to mint a fresh one.");
      } else if (e instanceof ApiError && e.status === 0) {
        setError(`Could not reach the backend: ${e.message} Is the server running on 127.0.0.1:8000?`);
      } else {
        setError(`Could not log in: ${String(e)}`);
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="vn-page">
      <div className="vn-card mx-auto max-w-xl vn-anim-in" aria-label="Log in to Vulnora">
        <p className="vn-eyebrow mb-3">Vulnora — local security auditing</p>
        <h1 className="vn-hero-title" style={{ fontSize: "1.75rem" }}>
          {sessionExpired ? "Your session expired" : "Log in to Vulnora"}
        </h1>
        <p className="vn-lede mt-3">
          {sessionExpired
            ? "Your dashboard session ended (sessions last 12 hours, and end on logout, token rotation, or a server restart). Log in again — you will return to the page you were on."
            : "This is the first run on this browser session. Enter the server token to start a dashboard session."}
        </p>
        <p className="mt-3 text-sm text-ink-muted">
          The token is printed <strong className="text-ink-body">once</strong> when the server starts
          (or set by the operator as <code className="vn-code">VULNORA_API_TOKEN</code>). It is exchanged
          for a session and never stored in the browser. If the token was lost, restart the server —
          it mints a fresh one and prints it once.
        </p>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
          className="mt-6"
        >
          <label htmlFor="vn-server-token" className="vn-stat-label">
            Server token
          </label>
          <input
            id="vn-server-token"
            type="password"
            autoComplete="current-password"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="vulnora_…"
            disabled={submitting}
            className="vn-field mt-2 w-full py-3 font-mono text-sm"
            aria-label="Server token"
            aria-describedby={error ? "vn-login-error" : undefined}
          />
          {error && (
            <p id="vn-login-error" className="mt-3 text-sm text-danger" role="alert">
              {error}
            </p>
          )}
          {rateLimited && (
            <p className="mt-2 text-xs text-ink-muted">
              The limit is 10 failed logins per 60 seconds; a correct token is also refused inside that window.
            </p>
          )}
          <button type="submit" disabled={submitting} className="vn-btn vn-btn-primary mt-5 px-5 py-3">
            {submitting ? "Logging in…" : "Log in"}
          </button>
        </form>
      </div>
    </div>
  );
}
