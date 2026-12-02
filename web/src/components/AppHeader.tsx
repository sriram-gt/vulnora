import { useState } from "react";
import { Link, NavLink } from "react-router-dom";

/** Application header (redesign §3): a polished product shell.
 * Desktop: a compact horizontal nav of text links — the active
 * page is identified by semibold text plus a 2px electric-blue
 * underline, never a pill button. Mobile: a hamburger opens a
 * drawer panel under the header; the drawer is rendered only
 * while open, so there are no duplicate nav links in the DOM.
 * The skip link lives in App.tsx, ahead of this header. */
const NAV = [
  { to: "/", label: "Overview", end: true },
  { to: "/findings", label: "Findings" },
  { to: "/assessments", label: "Assessments" },
  { to: "/reports", label: "Reports" },
  { to: "/scans", label: "Scans" },
  { to: "/settings", label: "Settings" },
] as const;

/** Vulnora mark: a V drawn in the blue→violet gradient on the
 * void background. The same mark is the favicon (public/favicon.svg). */
export function LogoMark({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 64 64" focusable="false">
      <defs>
        <linearGradient id="vn-logo-g" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#42b9ff" />
          <stop offset="1" stopColor="#9270ff" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="14" fill="#090d16" />
      <path d="M14 14 L32 50 L50 14" fill="none" stroke="url(#vn-logo-g)" strokeWidth="7" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function AppHeader({ onLogout }: { onLogout?: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <header className="vn-header">
      <div className="vn-header-inner">
        <Link to="/" className="vn-wordmark" onClick={() => setOpen(false)} aria-label="Vulnora — Overview">
          <LogoMark />
          <span className="vn-wordmark-text">VULNORA</span>
          <span className="font-mono text-xs font-normal text-ink-muted">prototype</span>
        </Link>
        <nav className="hidden items-center gap-x-1 md:flex" aria-label="Main">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={"end" in item && item.end}
              className={({ isActive }) => `vn-nav-link${isActive ? " font-semibold" : ""}`}
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-2">
          {onLogout && (
            <button type="button" className="vn-btn vn-btn-ghost hidden md:inline-flex" onClick={() => void onLogout()}>
              Log out
            </button>
          )}
          <div className="md:hidden">
            <button
              type="button"
              className="vn-btn vn-btn-ghost"
              aria-label={open ? "Close navigation" : "Open navigation"}
              aria-expanded={open}
              aria-controls="vn-mobile-nav"
              onClick={() => setOpen((v) => !v)}
            >
              <span>{open ? "✕" : "☰"}</span> Menu
            </button>
          </div>
        </div>
      </div>
      {open && (
        <nav id="vn-mobile-nav" className="vn-drawer md:hidden" aria-label="Mobile">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={"end" in item && item.end}
              className={({ isActive }) => `vn-drawer-link${isActive ? " font-semibold" : ""}`}
              onClick={() => setOpen(false)}
            >
              {item.label}
            </NavLink>
          ))}
          {onLogout && (
            <button
              type="button"
              className="vn-drawer-link text-left"
              onClick={() => {
                setOpen(false);
                void onLogout();
              }}
            >
              Log out
            </button>
          )}
        </nav>
      )}
    </header>
  );
}
