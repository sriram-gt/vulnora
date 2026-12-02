"""Project / framework discovery — pure local file reading, no network."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".next", ".vulnora", "__pycache__", "dist", "build", ".venv", "venv"}


@dataclass
class Discovery:
    root: str
    languages: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    package_manager: str = ""
    dependencies: dict[str, str] = field(default_factory=dict)
    is_nextjs: bool = False
    is_supabase: bool = False
    has_supabase_migrations: bool = False
    env_files: list[str] = field(default_factory=list)
    routes: list[str] = field(default_factory=list)       # app/**/route.ts, page.tsx
    server_actions: list[str] = field(default_factory=list)  # files containing 'use server'
    middleware: list[str] = field(default_factory=list)
    migration_files: list[str] = field(default_factory=list)
    supabase_client_files: list[str] = field(default_factory=list)
    # Phase 7: configuration evidence the risk engine re-derives live
    # (never copied from VALIDATION.md prose). has_pages_dir is the
    # Pages Router half of the CVE-2026-75604 precondition; a project
    # with no pages/ dir is App-Router-only for that verdict.
    has_pages_dir: bool = False
    pages_files: list[str] = field(default_factory=list)
    next_config_present: bool = False
    next_config_files: list[str] = field(default_factory=list)
    app_router_only: bool = False

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items()}


def _iter_files(root: Path):
    # Skip symlinked dirs/files: a symlink inside an untrusted project
    # could otherwise pull in files outside it (e.g. ~/.aws/credentials
    # linked as a .ts/.env file) and their contents into findings.
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames
                       if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink()]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.is_symlink():
                continue
            yield p


def discover(root: str | Path) -> Discovery:
    root = Path(root).resolve()
    d = Discovery(root=str(root))
    pkg_path = root / "package.json"
    if pkg_path.exists():
        try:
            pkg = json.loads(pkg_path.read_text())
        except Exception:
            pkg = {}
        deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
        d.dependencies = {k: str(v) for k, v in deps.items()}
        if "next" in deps:
            d.is_nextjs = True
            d.frameworks.append(f"next@{deps['next']}")
        if "react" in deps:
            d.frameworks.append(f"react@{deps['react']}")
        if "@supabase/supabase-js" in deps or "@supabase/ssr" in deps:
            d.is_supabase = True
            d.frameworks.append("supabase")
        if (root / "package-lock.json").exists():
            d.package_manager = "npm"
        elif (root / "pnpm-lock.yaml").exists():
            d.package_manager = "pnpm"
        elif (root / "yarn.lock").exists():
            d.package_manager = "yarn"
        d.languages.append("typescript" if any((root / f).exists() for f in ("tsconfig.json",)) else "javascript")
    # Supabase config / migrations even without the JS client
    if (root / "supabase").exists():
        d.is_supabase = True
        mig = root / "supabase" / "migrations"
        if mig.exists():
            d.has_supabase_migrations = True
            d.migration_files = sorted(str(p.relative_to(root)) for p in mig.glob("*.sql"))
    for f in _iter_files(root):
        rel = str(f.relative_to(root))
        if f.name.startswith(".env"):
            d.env_files.append(rel)
        if re.search(r"app/.*/(route|page)\.(ts|tsx|js|jsx)$", rel) or rel.endswith("middleware.ts") or rel.endswith("middleware.js"):
            if "middleware" in f.name:
                d.middleware.append(rel)
            else:
                d.routes.append(rel)
        if f.suffix in (".ts", ".tsx", ".js", ".jsx"):
            try:
                text = f.read_text(errors="ignore")
            except Exception:
                continue
            if "'use server'" in text or '"use server"' in text:
                d.server_actions.append(rel)
            if "supabase" in text.lower() and ("createClient" in text or "from(" in text or "auth" in text):
                d.supabase_client_files.append(rel)
    d.routes.sort(); d.server_actions.sort(); d.middleware.sort(); d.env_files.sort()
    # supabase_client_files MUST be sorted too: the list is built in
    # os.walk order, which differs between a project directory and a
    # copy of it (and can differ across filesystems), and the list feeds
    # the vulnora-check cache-key fingerprint. Without the sort the key
    # is walk-order-dependent, so a copied project invalidates its
    # shipped vulnora-check cache entry on first scan and the cache
    # never hits (Phase 10: this broke test_cold_warm_no_cache_equivalence,
    # test_osv_cache_ttl and test_three_consecutive_real_scans_deterministic
    # on /tmp copies while passing on overlayfs scratch). Every other
    # discovered list is already sorted; this one was missed.
    d.supabase_client_files.sort()
    # Phase 7: Pages Router / next.config presence, re-derived live
    # from the tree (used by the risk engine for config verdicts).
    # A pages/ dir under either root/ or root/src/ counts; next.config
    # is any next.config.* file at the project root.
    pages_dirs = [p for p in (root / "pages", root / "src" / "pages")
                  if p.is_dir()]
    d.has_pages_dir = bool(pages_dirs)
    if pages_dirs:
        d.pages_files = sorted(
            str(p.relative_to(root)) for pd in pages_dirs
            for p in sorted(pd.rglob("*")) if p.is_file())
    d.next_config_files = sorted(
        str(p.relative_to(root)) for p in root.glob("next.config.*")
        if p.is_file())
    d.next_config_present = bool(d.next_config_files)
    d.app_router_only = bool(
        d.is_nextjs and not d.has_pages_dir
        and any(r.startswith("app/") for r in d.routes))
    return d

