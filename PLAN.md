# VULNORA — Plan

**Scope (binding, founder-approved 2026-11-29):** Local project scanning only, for individual developers / indie SaaS builders. First framework: Next.js + Supabase. Python CLI only (Go launcher deferred). No DAST, no cloud AI, no auto-remediation, no source uploads. No fake findings — every finding comes from a real scanner run or an explicitly labelled Vulnora check.

**Scope amendment (founder requested 2026-12-26):** Add an authorized, one-response deployed-page audit. It is a separate local CLI/API/UI mode that makes at most one ordinary GET to the exact supplied public HTTP(S) URL. No redirects, crawling, payloads, exploit checks, private-network access, authenticated testing, or source uploads. Active DAST and site-wide claims remain deferred.

## Exact repository structure

```
vulnora/
  PLAN.md  README.md  pyproject.toml  requirements.txt  .gitignore
  cli/vulnora_cli/  __main__.py __init__.py
                    discovery.py scanners.py checks_nextjs_supabase.py
                    normalize.py privacy.py report.py store.py
  server/  app.py schemas.py db.py
  web/  package.json vite.config.ts tsconfig.json index.html
        src/main.tsx src/index.css src/api.ts
        src/pages/ Dashboard.tsx Projects.tsx AssessmentDetail.tsx FindingDetail.tsx
        src/components/ SeverityBadge.tsx FindingTable.tsx
  rules/  vulnora-nextjs.yaml vulnora-supabase.yaml vulnora-secrets.yaml
  fixtures/ vulnerable-nextjs-supabase/  clean-nextjs-supabase/  (each: README.md, package.json, .env.example, app/, lib/, supabase/migrations/)
  tests/  test_discovery.py test_normalize.py test_privacy.py test_checks.py
  tools/  scanner binaries (gitleaks 8.30.1, osv-scanner 2.7.1, trivy 0.76.2; semgrep via pip)
```

## Technologies / dependencies

| Layer | Choice | Why |
|---|---|---|
| CLI | Python 3.12, stdlib + Pydantic v2 | Fast to build, schemas map to Postgres later |
| Scanners (subprocess, JSON) | Gitleaks 8.30.1, Semgrep CE (Vulnora-owned rules only), Trivy 0.76.2, OSV-Scanner 2.7.1 | Established tools; no reinventing |
| Storage | SQLite (server) + JSON in `<project>/.vulnora/assessments/<id>.json` | Local-first; Pydantic schemas are the contract |
| Backend | FastAPI + Uvicorn, sqlite3 stdlib | No Postgres/Redis/Celery in prototype |
| Frontend | React 18 + TypeScript + Vite + Tailwind v4, Vite proxy to :8000 | Real data only, via `/api/*` |
| Tests | pytest | Discovery, normalize/dedupe, privacy, checks |

Scanner binaries are resolved in order: `VULNORA_TOOLS` env, `tools/` in repo, then `PATH`. If a binary is missing, the assessment records `scanner-unavailable` / Not Verified — never faked.

## Day-by-day breakdown

### Day 1 — CLI, discovery, scanners, schema, local report
- [x] Repo structure, venv, deps, scanner binaries verified
- [ ] `vulnora scan <path>` — discovery, run scanners, normalize, dedupe, store JSON, print summary
- [ ] `vulnora report <assessment>` — HTML + JSON local report
- [ ] `vulnora serve` — start FastAPI backend
- [ ] Normalized finding schema (Pydantic): id, title, category, severity, confidence, cwe/cve, owasp, asset, source_scanner, rule_id, evidence refs, provenance (`deterministic` | `vulnora-check`), status, first_seen, last_seen
- [ ] Privacy redaction applied to every stored/displayed secret value

### Day 2 — Next.js + Supabase checks, evidence, fixtures
- [ ] Vulnora checks: Server Actions without auth; API route without auth; `NEXT_PUBLIC_` service-role / secret exposure; middleware-only auth warning; Supabase RLS disabled / `using(true)` / missing `WITH CHECK`; service_role key in client code; public storage policy
- [ ] Route inventory (routes, actions, middleware, RLS tables)
- [ ] Evidence + provenance on every Vulnora check (file:line, redacted excerpt)
- [ ] Test on both fixtures: vulnerable must produce real findings, clean materially fewer

### Day 3 — Dashboard, E2E
- [ ] FastAPI: projects, assessments, findings, finding detail, scan trigger (runs real CLI)
- [ ] React: Dashboard, Projects, AssessmentDetail, FindingDetail; severity/confidence visualisation; loading/empty/error states
- [ ] Vite proxy to FastAPI :8000; every button works or is absent
- [ ] E2E: scan fixture via dashboard, counts match CLI JSON; `npm run build` passes; pytest passes

## Acceptance criteria

| Day | Criterion (measurable) |
|---|---|
| 1 | `vulnora scan fixtures/vulnerable-nextjs-supabase` exits 0, writes `.vulnora/assessments/<id>.json` with findings from ≥2 real scanners, schema validates, no unredacted secret in the JSON — **Phase 10 note:** on this VM a cold scan exits **3 (partial, OSV only)** because OSV offline DBs cannot be provisioned here; exit 0 holds only for a warm scan (cached OSV) or a host with OSV DBs. The assessment is still written with all valid findings. See `VALIDATION.md` §11. |
| 1 | `vulnora report` produces HTML + JSON that open and match the JSON counts |
| 2 | Vulnerable fixture: ≥5 Vulnora-check findings (incl. at least one Server Action, one RLS, one secret-exposure). Clean fixture: 0 secret-exposure and 0 RLS-disabled findings, and fewer total findings than vulnerable. **Verified 2026-11-29:** vulnerable 51 total (7 Vulnora-check), clean 30 total (0 Vulnora-check, 0 secrets). Clean still has 30 dependency findings — real OSV/Trivy output for Next 14.2.32, not a fixture failure; the clean fixture fixes the Vulnora-check categories, it does not claim a vulnerability-free dependency tree. **Phase 10 correction (2026-12-02, layered counts — see `VALIDATION.md` §11):** the 2026-11-29 figures are freeze-era. Since the 2026-11-30 dependency upgrades the clean fixture scans **0** (Next 15.5.29); the vulnerable fixture is **54 raw / 51 canonical** (5/21/21/4), raw per-scanner gitleaks 2 / semgrep 2 / trivy 43 / osv 41 / vulnora-check 9, canonical per-scanner gitleaks 2 / semgrep 2 / trivy 43 / vulnora-check 8. The "7 Vulnora-check" above was the pre-validation count; the current raw count is 9. |
| 2 | pytest passes (discovery, normalize/dedupe, privacy, checks) — **Phase 10 true baseline on the merged tree (2026-12-02): 806 passed, 6 failed** (OSV-cache-expiry class, Phase 10 §6 fix in progress); frontend 68 passed (13 files). See `VALIDATION.md` §11. |
| 3 | Dashboard loads projects/assessments/findings from the API (not hardcoded), finding detail shows evidence + remediation guidance, scan trigger from UI produces a new assessment whose counts match the CLI for the same target |
| 3 | `npm run build` passes; no non-functional buttons; no fake findings anywhere |

## Explicitly deferred

Go launcher and production packaging; Postgres/Redis/Celery; cloud AI orchestration and LangGraph; Ollama (optional only if time permits at the very end — omitted if not); active DAST / broader deployed-target scanning beyond the bounded authorized website audit (Phases 11–12); ZAP, Nuclei, Checkov, Bandit, Hadolint; auto-remediation / code patching; multi-user auth, organisations, RBAC; compliance reporting; Windows/macOS packaging and code signing.

