import { useState } from "react";
import { ApiError, api } from "../api";
import "../styles/workspace-tools.css";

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
        setError("That token was not accepted. Check the token from your server and try again.");
      } else if (e instanceof ApiError && e.status === 0) {
        setError("Could not reach the backend. Check that the local server is running and try again.");
      } else {
        setError("Could not log in. Check the local server and try again.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="vn-page vn-login">
      <section className="vn-login-layout vn-anim-in" aria-labelledby="vn-login-title">
        <header>
          <p className="vn-workspace-label">Workspace access</p>
          <h1 id="vn-login-title" className="vn-page-title">
            {sessionExpired ? "Your session expired" : "Log in to Vulnora"}
          </h1>
          <p className="vn-lede mt-3">
            {sessionExpired
              ? "Log in again to return to the page you were on."
              : "Connect to the Vulnora server running on your machine."}
          </p>
        </header>
        <div className="vn-login-form">
          <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
            <label htmlFor="vn-server-token" className="vn-card-title">Server token</label>
            <p id="vn-token-hint" className="text-sm text-ink-body mt-1">
              Paste the token from the terminal where Vulnora started.
            </p>
            <input
              id="vn-server-token" type="password" autoComplete="current-password"
              autoCapitalize="none" spellCheck={false}
              value={token} onChange={(e) => setToken(e.target.value)} disabled={submitting}
              className="vn-field w-full mt-3 font-mono" placeholder="vulnora_…"
              aria-describedby={error ? "vn-token-hint vn-login-error" : "vn-token-hint"}
            />
            {error && <p id="vn-login-error" className="mt-3 text-sm text-danger" role="alert">{error}</p>}
            {rateLimited && <p className="mt-2 text-sm text-ink-muted">The server allows 10 failed attempts per 60 seconds. Even a correct token is refused during that window.</p>}
            <button type="submit" disabled={submitting} className="vn-btn vn-btn-primary vn-login-submit">
              {submitting ? "Logging in…" : "Log in"}
            </button>
          </form>
          <p className="vn-login-footnote">Vulnora exchanges your token for a 12-hour session. The dashboard does not save your token.</p>
          <details className="vn-workspace-help">
            <summary>Where do I find my token?</summary>
            <p>A newly generated token is printed once at startup. If your server uses <code>VULNORA_API_TOKEN</code>, use the value set by its operator. Restarting does not reveal an existing token.</p>
          </details>
        </div>
      </section>
    </div>
  );
}
