# VULNORA — 3-Day Prototype (frozen 2026-11-29)

Local-first application security auditing for individual developers and indie SaaS builders. First framework: **Next.js + Supabase**. Local project scanning only — no source uploads, no DAST, no cloud AI, no auto-remediation.

**Frozen prototype.** No features are being added. Validation and freeze corrections are recorded in [VALIDATION.md](VALIDATION.md) (§1–§10). This is not a production-security claim.

> **Warning: Scanner isolation is NOT implemented in this prototype. Do not scan arbitrary untrusted repositories.**
>
> Scanners run as your user, with full filesystem access. Only scan projects you trust.

See [PLAN.md](PLAN.md) for the exact plan, acceptance criteria and deferred list.

## Setup and run (exact instructions)

```bash
cd ~/workspace/vulnora
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
# Scanner binaries: tools/ contains gitleaks 8.30.1, osv-scanner 2.7.1, trivy 0.76.2;
# semgrep comes from pip. If a scanner binary is missing, the assessment records it
# as scanner-unavailable / Not Verified — never faked.

# Scan a project (prints the isolation warning first)
PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan fixtures/vulnerable-nextjs-supabase
PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan fixtures/clean-nextjs-supabase

# Local report (JSON + HTML)
PYTHONPATH=cli .venv/bin/python -m vulnora_cli report <assessment-id> --project fixtures/vulnerable-nextjs-supabase

# Backend + dashboard — loopback only
PYTHONPATH=cli .venv/bin/python -m vulnora_cli serve          # FastAPI on http://127.0.0.1:8000 (binds 127.0.0.1 only; there is no --host option)
cd web && npm install && npm run dev           # Vite on http://127.0.0.1:5173 (proxies /api to :8000)

# Tests
.venv/bin/python -m pytest tests/ -q           # 41 passed
cd web && npm run build
```

**Loopback only, verified 2026-11-29:** the server binds `127.0.0.1:8000` only (`ss -tlnp` shows no other listener), it is reachable on `127.0.0.1:8000` and not reachable on the machine's external IP. Vite binds `127.0.0.1:5173` only. Loopback binding is not authentication — anyone who can reach `127.0.0.1:8000` on this machine can trigger a scan of an allowlisted directory.

## Findings — how to read them

Every finding has a source: a real scanner run (`gitleaks`, `semgrep`, `trivy`, `osv-scanner`) or an explicitly labelled Vulnora check (`vulnora-check`, provenance `vulnora-check`). Severity and confidence are separate. Secret values are redacted before storage or display — the stored JSON never contains a raw secret.

Severity is the vulnerability's severity (GHSA/CVSS where available), **not** proof it is exploitable in this application. Dependency findings mean the installed version is in the affected range; their reachability in this application is **unproven** unless app code is shown calling the vulnerable function. A critical dependency finding is therefore **not a confirmed exploitable vulnerability**. The dashboard and reports label this explicitly per finding (dependency vulnerability / application applicability / reachability / confidence).

Latest verified results (freeze rerun): vulnerable fixture **53 findings (7 critical, 21 high, 21 medium, 4 low)**, assessment `3338c6437c37`; clean fixture **30 findings (3 critical, 12 high, 13 medium, 2 low)**, assessment `4b1afe78c8ae`. The clean fixture's 3 criticals are dependency vulnerabilities with unproven reachability (see VALIDATION.md §1–§2); they are kept at critical as dependency severity and are actionable by upgrading, not presented as confirmed exploitable.

## Final limitations

- **No scanner isolation** — scanners parse arbitrary repo files as the CLI user with full filesystem access; Trivy downloads its DB and OSV queries the network. Do not scan untrusted repositories.
- **No API auth** — the prototype binds loopback only; `POST /api/scans` is path-confined and single-scan, but anyone on this machine who can reach `127.0.0.1:8000` can trigger a scan.
- **Redaction is pattern-based, not a guarantee** — unlabelled short secrets and formats no pattern covers can still leak (see VALIDATION.md §4).
- **Reachability is not proven for most dependency findings** — the audit marks them Unknown / unproven; no call-graph analysis in this prototype.
- **Dependency coverage is lockfile-bound** — packages in `package.json` but absent from the lockfile are unscanned.
- **No sandbox, no DAST, no cloud AI, no auto-remediation, no multi-tenancy** — all deferred, as in PLAN.md.

## Layout

- `cli/vulnora_cli/` — CLI: discovery, scanner runners, Vulnora checks, normalisation, privacy, report, store
- `server/` — FastAPI backend over SQLite
- `web/` — React + TypeScript + Vite + Tailwind dashboard (AMOLED dark)
- `rules/` — Vulnora-owned Semgrep rules only (never Semgrep registry rules)
- `fixtures/` — seeded vulnerable and clean Next.js + Supabase samples
- `tests/` — pytest
