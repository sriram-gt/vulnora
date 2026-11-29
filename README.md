# Vulnora

**Build with AI. Verify with Vulnora.**

Vulnora is a local-first application security auditor for individual developers and indie SaaS builders. Point it at a project on your own machine and it finds vulnerabilities, insecure configurations, and leaked secrets — with evidence for every finding and no source code ever leaving your machine.

> **Warning: Scanner isolation is NOT implemented in this version. Do not scan arbitrary untrusted repositories.**
>
> Scanners run as your user, with full filesystem access. Only scan projects you trust.

**Status:** frozen as of 2026-11-29. This snapshot is not under active development — no new features are being added to it. Validation results and the freeze corrections are recorded in [VALIDATION.md](VALIDATION.md). This is not a production-security claim.

---

## What it does

- **Scans local projects** with established tools — no reinvented scanners:
  - [Gitleaks](https://github.com/gitleaks/gitleaks) 8.30.1 — leaked secrets
  - [Semgrep CE](https://semgrep.dev/) 1.79.0 — code patterns, using **Vulnora-owned rules only** (`rules/`)
  - [Trivy](https://github.com/aquasecurity/trivy) 0.76.2 and [OSV-Scanner](https://github.com/google/osv-scanner) 2.7.1 — known dependency vulnerabilities, corroborated against each other
- **Adds Vulnora's own checks** for the first supported stack, **Next.js + Supabase**:
  - Server Actions and API routes without authentication
  - `NEXT_PUBLIC_` exposure of service-role keys and secrets
  - Middleware-only authentication
  - Supabase Row Level Security disabled, `USING (true)` policies, and policies missing `WITH CHECK`
- **Normalises everything into one finding schema** — every finding carries its scanner source, rule, file and line evidence, severity, and provenance. A finding is either from a real scanner run or an explicitly labelled Vulnora check. Nothing is faked.
- **Redacts secrets before storage or display** — stored reports never contain a raw secret value.
- **Shows results in a dashboard** — React + TypeScript + Vite + Tailwind, dark interface, with projects, assessments, findings, and per-finding evidence and remediation guidance.

## How to read a finding

Severity and exploitability are **not the same thing**, and Vulnora keeps them separate:

| Field | What it means |
|---|---|
| **Dependency vulnerability** | The installed version is in the affected range for a known CVE/GHSA. |
| **Application applicability** | Whether the vulnerable code path is present in *this* scanned configuration. |
| **Reachability** | Whether the vulnerable function was shown to be called by this application. Usually **unproven** — there is no call-graph or runtime analysis in this version. |
| **Confidence** | How the finding was established: verified, corroborated by two scanners, single-source, or hypothesis. |

Severity is the vulnerability's severity (GHSA/CVSS where available). A critical dependency finding is therefore **not a confirmed exploitable vulnerability** in your application — the dashboard and reports label this explicitly on every dependency finding.

## Quick start

```bash
# 1. Clone and install Python dependencies
git clone https://github.com/sriram-gt/vulnora.git
cd vulnora
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# 2. Scanner binaries
# tools/ is not committed to the repo. Install the scanners yourself:
#   gitleaks 8.30.1, osv-scanner 2.7.1, trivy 0.76.2
# Semgrep comes from pip (see requirements.txt).
# Binaries are resolved in order: $VULNORA_TOOLS, tools/ in the repo, then $PATH.
# If a scanner is missing, the assessment records it as
# scanner-unavailable / Not Verified — never faked.

# 3. Scan a project (prints the isolation warning first)
PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan fixtures/vulnerable-nextjs-supabase
PYTHONPATH=cli .venv/bin/python -m vulnora_cli scan fixtures/clean-nextjs-supabase

# 4. Local report (JSON + HTML)
PYTHONPATH=cli .venv/bin/python -m vulnora_cli report <assessment-id> --project fixtures/vulnerable-nextjs-supabase

# 5. Backend + dashboard — loopback only
PYTHONPATH=cli .venv/bin/python -m vulnora_cli serve
# FastAPI on http://127.0.0.1:8000 — binds 127.0.0.1 only; there is no --host option

cd web && npm install && npm run dev
# Vite on http://127.0.0.1:5173 — proxies /api to :8000

# 6. Tests
.venv/bin/python -m pytest tests/ -q   # 41 passed
cd web && npm run build
```

## Verified results

Scanned 2026-11-29, freeze rerun:

| Fixture | Findings | Breakdown |
|---|---|---|
| Vulnerable (`fixtures/vulnerable-nextjs-supabase/`) | **53** | 7 critical, 21 high, 21 medium, 4 low — assessment `3338c6437c37` |
| Clean (`fixtures/clean-nextjs-supabase/`) | **30** | 3 critical, 12 high, 13 medium, 2 low — assessment `4b1afe78c8ae` |

The clean fixture's 3 criticals are dependency vulnerabilities in `next` 14.2.32 with unproven reachability (see [VALIDATION.md](VALIDATION.md) §1–§2). They are kept at critical as dependency severity and are actionable by upgrading — not presented as confirmed exploitable. The clean fixture does **not** claim a vulnerability-free dependency tree.

Full audit tables, the per-critical deep dives, and the before/after results are in [VALIDATION.md](VALIDATION.md).

## Limitations — read before you use it

- **No scanner isolation.** Scanners parse arbitrary repo files as the CLI user with full filesystem access; Trivy downloads its database and OSV queries the network. Do not scan untrusted repositories.
- **No API authentication.** The server binds loopback only (`127.0.0.1:8000`, verified: reachable on loopback, not on the machine's external IP), and `POST /api/scans` is path-confined and single-scan — but anyone on this machine who can reach `127.0.0.1:8000` can trigger a scan. Loopback binding is not authentication.
- **Redaction is pattern-based, not a guarantee.** Unlabelled short secrets and formats no pattern covers can still leak (see VALIDATION.md §4).
- **Reachability is not proven for most dependency findings.** They are marked Unknown / unproven; no call-graph analysis in this version.
- **Dependency coverage is lockfile-bound.** Packages in `package.json` but absent from the lockfile are unscanned.
- **Local only.** No DAST, no cloud AI, no auto-remediation, no multi-tenancy, no Postgres/Redis/Celery — all deferred, as in [PLAN.md](PLAN.md).

## Project layout

```
vulnora/
  cli/vulnora_cli/   CLI: discovery, scanner runners, Vulnora checks,
                     normalisation, privacy, report, store
  server/            FastAPI backend over SQLite (loopback only)
  web/               React + TypeScript + Vite + Tailwind dashboard
  rules/             Vulnora-owned Semgrep rules only
                     (never Semgrep registry rules — see VALIDATION.md)
  fixtures/          Seeded vulnerable and clean Next.js + Supabase samples
  tests/             pytest — 41 tests
  PLAN.md            Plan, acceptance criteria, and deferred list
  VALIDATION.md      Validation & hardening report (§1–§10)
```

## Documentation

- [PLAN.md](PLAN.md) — scope, architecture decisions, and what was deferred
- [VALIDATION.md](VALIDATION.md) — the full validation report: clean-fixture audit table, critical-finding deep dives, redaction and subprocess hardening, and the freeze corrections

