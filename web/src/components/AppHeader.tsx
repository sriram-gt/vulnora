import { useEffect, useRef, useState } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import "./workspace.css";

const groups = [
  {
    name: "Workspace",
    links: [
      { to: "/", label: "Overview", shape: "M3 3h7v7H3z M14 3h7v4h-7z M14 11h7v10h-7z M3 14h7v7H3z" },
      { to: "/findings", label: "Findings", shape: "M3 4h18v16H3z M7 9h10 M7 15h6" },
      { to: "/assessments", label: "Assessments", shape: "m3 7 9-4 9 4-9 4z M3 12l9 4 9-4 M3 17l9 4 9-4" },
      { to: "/reports", label: "Reports", shape: "M5 3h9l5 5v13H5z M14 3v6h5 M9 13h6 M9 17h6" },
    ],
  },
  {
    name: "Audit tools",
    links: [
      { to: "/scans", label: "Scans", shape: "M8 3H3v5 M16 3h5v5 M21 16v5h-5 M8 21H3v-5 M6 12h12" },
      { to: "/website-audits", label: "Website audit", shape: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M3 12h18 M12 3c5 5 5 13 0 18-5-5-5-13 0-18z" },
    ],
  },
  {
    name: "System",
    links: [{ to: "/settings", label: "Settings", shape: "M3 6h5m4 0h9 M3 12h11m4 0h3 M3 18h3m4 0h11 M8 3v6 M15 9v6 M8 15v6" }],
  },
] as const;

function Icon({ shape }: { shape: string }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" role="presentation" focusable="false">
      <path d={shape} />
    </svg>
  );
}

export function LogoMark({ size = 32 }: { size?: number }) {
  return <img src="/favicon.svg" alt="" width={size} height={size} />;
}

export function workspaceTitle(path: string) {
  if (path === "/compare") return "Compare assessments";
  if (/^\/assessments\/[^/]+\/findings\/[^/]+\/?$/.test(path)) return "Finding detail";
  for (const group of groups) {
    for (const { to, label } of group.links) {
      if (path === to || (to !== "/" && path.startsWith(to + "/"))) return label;
    }
  }
  return "Page not found";
}

export default function AppHeader({ onLogout }: { onLogout?: () => void }) {
  const [open, setOpen] = useState(false);
  const menu = useRef<HTMLButtonElement>(null);
  const { pathname } = useLocation();

  useEffect(() => { setOpen(false); }, [pathname]);
  useEffect(() => {
    if (!open) return;
    function dismiss(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setOpen(false);
        menu.current?.focus();
      }
    }
    document.addEventListener("keydown", dismiss);
    return () => document.removeEventListener("keydown", dismiss);
  }, [open]);

  // On the current route there's no route transition to focus the content for us.
  function closeMenu() {
    if (open) document.getElementById("main-content")?.focus();
    setOpen(false);
  }

  return (
    <header className="vn-shell-nav" onBlur={(e) => {
      if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false);
    }}>
      <div className="vn-shell-bar">
        <Link to="/" className="vn-shell-brand" aria-label="Vulnora — Overview" onClick={closeMenu}>
          <LogoMark />
          <span>Vulnora</span>
        </Link>
        <span className="vn-shell-location">{workspaceTitle(pathname)}</span>
        <button type="button" className="vn-shell-toggle" ref={menu}
          aria-label={open ? "Close navigation" : "Open navigation"}
          aria-expanded={open} aria-controls="workspace-navigation"
          onClick={() => setOpen((v) => !v)}>
          <Icon shape={open ? "m6 6 12 12 M18 6 6 18" : "M3 7h18 M3 12h18 M3 17h18"} />
          Navigation
        </button>
      </div>
      <div id="workspace-navigation" className="vn-shell-links" data-open={open}>
        <nav aria-label="Main">
          {groups.map(({ name, links }) => (
            <div className="vn-shell-group" key={name}>
              <p className="vn-shell-grouplabel">{name}</p>
              <ul>
                {links.map(({ to, label, shape }) => (
                  <li key={to}>
                    <NavLink to={to} end={to === "/"} onClick={closeMenu}
                      className={({ isActive }) => "vn-shell-link" + (isActive ? " font-semibold" : "")}>
                      <Icon shape={shape} />{label}
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        {onLogout && (
          <div className="vn-shell-session">
            <button type="button" onClick={() => { closeMenu(); void onLogout(); }}>
              <Icon shape="M10 3H4v18h6 M10 12h11m-4-4 4 4-4 4" />Log out
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
