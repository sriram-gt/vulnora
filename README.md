# Vulnora

Vulnora is a local-first security auditor for developers working on Next.js and Supabase applications. It answers two different questions: **what do the source and lockfiles tell me about this project?** and **what can I see in one response from my deployed site?** You can use either mode without the other.

| Input | What you get |
| --- | --- |
| A local repository | Code, dependency, configuration and secret findings, with their sources, evidence and scanner coverage. Rescan to see what changed. |
| A public page you own or have permission to check | A report on the connection, headers, cookie attributes and static HTML from at most one GET. No login, JavaScript execution, crawling or redirect following. |

For a concrete example, compare the [sample notes migration](fixtures/vulnerable-nextjs-supabase/supabase/migrations/001_init.sql) with its [corrected counterpart](fixtures/clean-nextjs-supabase/supabase/migrations/001_init.sql). The first creates a table without enabling row-level security and declares a read policy with `USING (true)`. Those are **two** things to review: enabling RLS alone would still leave a permissive policy. Vulnora keeps the findings distinct.

## Quick start

Use a **Linux shell**. CI runs on Ubuntu 24.04 with Python 3.12 and Node.js 24; Node is only needed for the dashboard. On Windows, use Linux under WSL2 rather than native PowerShell: the CLI uses Unix file locking. The pinned scanner binaries are for Linux x86-64, and full repository scanning also needs a working Bubblewrap sandbox.

```bash
git clone https://github.com/sriram-gt/vulnora.git
cd vulnora
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
vulnora --help
```

Keep the checkout: the editable install lets the CLI find the project's server, rules and scanner manifest. The base install is enough to start the dashboard or use the website audit; it does **not** install the repository scanners.

### Scan a repository

First follow [repository scanner setup](docs/REPOSITORY-SCANS.md). Then, from the checkout with the virtual environment active:

```bash
vulnora scan fixtures/vulnerable-nextjs-supabase
```

The summary prints an assessment ID and the path to its JSON file. To also generate a standalone HTML report, replace `ASSESSMENT_ID` below with that ID:

```bash
vulnora report ASSESSMENT_ID --project fixtures/vulnerable-nextjs-supabase
```

Open the HTML file under the scanned project's `.vulnora/reports/`. Look at **scanner coverage before the finding count**. A missing scanner, unavailable database or failed sandbox probe can leave an assessment marked `PARTIAL` (exit 3). The findings that were collected are still saved; zero findings with incomplete coverage is not a clean result.

### Check a deployed page

Replace the example URL with an ordinary public page you are authorized to inspect. A public URL is not, by itself, permission.

```bash
vulnora website-audit https://your-deployment.example/ --authorized --json
```

The server sees a real request. Don't use signed links, URLs containing secrets or endpoints that perform an action. Vulnora rejects credentials, queries, fragments, non-public destinations and nonstandard ports. The report identifies the origin, not the submitted path; it does not create a repository assessment. See [website audit coverage and exit codes](docs/WEBSITE-AUDIT.md) for what `complete`, `partial` and `failed` mean.

### Open the dashboard

In the active Python environment, run:

```bash
vulnora serve
```

In a **second terminal**, from the checkout:

```bash
cd web
npm ci
npm run dev
```

Open **http://127.0.0.1:5173** and sign in with the token printed when the API first creates it. The API listens on `127.0.0.1:8000`. It doesn't print an existing token again; see [token setup and recovery](docs/API-AUTHENTICATION.md).

Start a repository scan in **Scans** to have its result imported into **Assessments**. There you can compare runs of the same project, inspect evidence and export stored results as JSON or HTML. PDF uses the browser's print dialog. **Website audit** is separate: you can download its redacted report without adding it to repository history.

## What a result means

- **Source matters.** Gitleaks checks for secrets; Semgrep runs Vulnora's own rules; Trivy and OSV-Scanner check known dependency vulnerabilities. Built-in checks look for patterns in Next.js routes, Server Actions and Supabase migrations. A finding shows which check produced it. A package missing from a lockfile may not be assessed.
- **Severity is not proof of exploitability.** A dependency match says the installed version is affected. It does not prove this application calls the vulnerable code. The [risk score](docs/RISK-MODEL.md) helps prioritize review; it is not a probability or evidence of an attack.
- **A suggested fix is not an applied fix.** Review the location and context, make the change yourself, then rescan with comparable coverage. Losing scanner coverage is not evidence that an issue was resolved.
- **Local does not mean safe to share.** Repository source stays on your machine. Redaction is best effort: reports may still contain sensitive paths or unrecognized secrets. Keep `.vulnora/` out of version control and review exports before sharing. A website check cannot verify server-side authorization, database access or business logic.

## Development and verification

The [Python CLI](cli/vulnora_cli) handles scanning and reporting. The [FastAPI service](server) stores dashboard data in SQLite; the [React and TypeScript frontend](web/src) talks to it through a local Vite proxy. There is no hosted scan service or cloud AI dependency.

For frontend changes, run `npm test` and `npm run build` from `web/` after `npm ci`. For the Python suite and real-scanner fixtures, use the [CI setup and test groups](docs/CI.md); tests requiring working isolation are not interchangeable with unit tests.

| If you need to… | Read |
| --- | --- |
| Configure scanners, diagnose partial coverage or manage the cache | [Repository scans](docs/REPOSITORY-SCANS.md) · [Dependency integrity](docs/DEPENDENCY-INTEGRITY.md) |
| Understand what a local audit can access | [Threat model](docs/THREAT-MODEL.md) · [Scanner isolation](docs/SCANNER-ISOLATION.md) · [Allowed scan roots](docs/SCAN-ROOTS.md) |
| Interpret an export or reconcile history | [Reporting](docs/REPORTING.md) · [Store reconciliation](docs/STORE-RECONCILIATION.md) · [Redaction](docs/REDACTION.md) |
| Check the evidence for a particular revision | [GitHub Actions](https://github.com/sriram-gt/vulnora/actions) · [Validation record](VALIDATION.md) · [Benchmarks](BENCHMARKS.md) |
