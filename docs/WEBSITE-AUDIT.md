# Check an authorized deployment

Use the local repository scan for source code, dependencies and database rules.
Use **website-audit** when you own a deployed site or its owner has given you
permission to inspect it. A public URL alone is not permission.

In the authenticated dashboard open **Website audit**, enter the exact public URL, and confirm ownership or permission for each submission. Website reports are displayed in that session instead of automatically adding a local project assessment. Use the severity filter to inspect findings and download the full redacted JSON report locally; filtering does not change exported findings or coverage. Clear from page discards the local URL and report; it cannot recall a request that was already sent.

With Vulnora installed:

```console
vulnora website-audit https://your-deployment.example/ --authorized
vulnora website-audit https://your-deployment.example/ --authorized --json
vulnora website-audit https://your-deployment.example/ --authorized --json --fail-on medium
```

From the repository, use `PYTHONPATH=cli python -m vulnora_cli website-audit`
instead of `vulnora website-audit`. Replace the example with the deployment URL.
On Windows PowerShell, set `$env:PYTHONPATH = "cli"` first, then run
`python -m vulnora_cli website-audit <URL> --authorized`.

**What happens:** Vulnora makes at most one ordinary HTTP GET to the exact URL,
using no login, session cookies or browser. A request is visible to the server
and may enter its access log. Supply a public page intended for viewing, not an
action, signed link or sensitive path. Only standard HTTP(S) ports are allowed.
URL user information, queries, fragments and non-public destinations are refused; every resolved peer must be public and connections are pinned to checked addresses. The deadline is 8 seconds, HTTP framing is capped at 64 KiB and static identity-encoded HTML at 256 KiB. No browser, proxy or additional HTTP request is used. Ambiguous or incomplete HTTP framing is refused; consumed chunk delimiters, extensions and trailers count toward the HTTP metadata budget, and trailers are not used as header observations. Markup is inspected only for supported identity-encoded UTF-8/ASCII HTML; invalid or unsupported encodings are not assumed to be safe.
Redirects are not followed. For a redirect, enter the authorized canonical URL
separately; no destination is tested automatically.

**What it checks:** transport and response security headers, cookie attributes,
and supported patterns in static HTML returned by the page. Findings describe
visible evidence and how to harden the deployment. No links or scripts are
loaded; no forms are submitted, exploits attempted or extra routes guessed. Phase 12 adds conservative observations for permissive cross-origin referrer policies, partitioned cookies lacking Secure, a presented certificate nearing expiry, password forms defaulting to GET and cross-origin links explicitly requesting an opener. These are declarative observations; the browser, certificate renewal and actual submissions or disclosures are not tested.
Phase 13 adds low-severity observations for canonical secure/host-prefixed
cookie declarations missing required attributes and excludes clearly expired
declarations when expiration is unambiguous. It also notes ordinary
cross-origin HTTPS stylesheet declarations without integrity metadata and
reduces false observations in inert markup. Cookies are not stored, and
stylesheets are not fetched or validated.
Source code, dependencies, authentication, business logic and database access
need separate review. A zero-finding result does **not** mean the site is secure.

**Reading the result:** `complete` means the applicable passive checks on the
single page finished. `partial` means there is a response but some checks could
not inspect the intended page: e.g. a redirect, a non-HTML response, truncated
HTML or unavailable TLS metadata. `failed` means there was no usable response;
look at the coverage details. The CLI returns 0 for complete by default (even if it found hardening issues), 2 for a refused invocation, and 3 for partial/failed. Optional `--fail-on {info,low,medium,high,critical}` returns 1 for a complete report with a finding meeting or exceeding that severity; it never hides findings or overrides incomplete coverage.

JSON output contains `target` (origin only, even for a specific path),
`checked_at` (UTC), `mode`, `status`, `http_status`, `findings`, `coverage` and
`limitations`. Each finding has a rule ID, title, severity, short safe evidence,
remediation and confidence. Raw response bodies, cookies, URL paths and header
values are not included. The path is used only for the exact authorized GET;
it is not passed to downstream checks. This mode does not write a repository assessment;
redirect stdout yourself if you want to keep the report.
The authenticated website-audit API accepts a bounded JSON request (32 KiB)
and refuses duplicate keys or ambiguous consent before beginning the audit.
The CLI and API validate the report against the submitted origin and the four
coverage areas before serializing it. A result whose shape or outcome is
inconsistent is withheld rather than presented as a successful audit.
The dashboard also validates this contract before displaying or exporting it.
