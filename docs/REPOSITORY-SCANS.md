# Running repository scans

Start with the [editable install in the README](../README.md#quick-start). Run the commands below at the repository root, in the same active virtual environment. The dashboard and passive website audit don't require any of these scanner binaries.

## Provision the scanner host

The [CI setup](../.github/actions/setup-vulnora/action.yml) uses Ubuntu 24.04 on x86-64, Python 3.12 and Bubblewrap. Use the pinned releases in [the manifest](../tools/checksums.json), not whichever scanner happens to be on your PATH.

1. Install the distribution's `bubblewrap` package. Its presence alone isn't enough: the running user must be able to create the required namespaces. The first line of a scan reports whether isolation works on this host. Don't disable isolation or run untrusted repositories as root to get a green result.
2. Install Semgrep and the standalone scanner binaries. The general `requirements.txt` specifies a different Semgrep version; use the hash-pinned file for scanners, as CI does.

   ```bash
   python -m pip install --require-hashes -r requirements-semgrep-hashed.txt
   python .github/scripts/install_scanners.py
   ```

   The installer downloads Gitleaks, Trivy and OSV-Scanner into `tools/` and verifies the release and executable hashes. [Dependency integrity](DEPENDENCY-INTEGRITY.md) explains what is verified for each tool.
3. Provision vulnerability data **before** scanning. External scanner processes are isolated from the network. On a fresh host, populate the Trivy database with:

   ```bash
   ./tools/trivy image --download-db-only
   ```

   OSV needs offline databases for the project ecosystems. Set `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` to their cache root when using a nondefault location. Without those databases, a cold scan may finish with OSV marked unavailable; a Trivy finding is not evidence that OSV ran. See [scanner isolation and cache locations](SCANNER-ISOLATION.md).

By default the host-side remediation step can check whether a suggested npm package version exists. That lookup sends the package name and proposed version, not source code. To disable it for a scan:

```bash
VULNORA_REGISTRY_CHECK=0 vulnora scan fixtures/vulnerable-nextjs-supabase
```

## Read the outcome

| Default `vulnora scan` exit | Meaning |
| --- | --- |
| `0` | Requested coverage completed; there can still be findings. |
| `2` | Invocation or preflight failed. Check the path, permissions and available temporary space. |
| `3` | Incomplete coverage. The CLI saves the assessment and identifies the incomplete scanners. |

Inspect `scanner_details` and `incomplete_scanners` in the assessment JSON. A failed scanner is different from one that was not applicable to the project. Jobs started in the dashboard are in memory and don't survive a server restart. The default API scan boundary is your home directory: choose a project *within* it, not the whole home directory, or configure [allowed roots](SCAN-ROOTS.md).

The scanned project owns its `.vulnora/` directory. Assessments, HTML/JSON exports, scanner cache, local identity key and finding history live there. Protect these files. The key is used to match credentials across rescans; it should not be shared or committed.

## Repeat a scan

Use `vulnora scan PATH --cache-info` for cache statistics. `--no-cache` bypasses reads and writes for one run; `--clear-cache` clears that project's scanner cache and exits without scanning. Only successful scanner results are eligible for caching. The assessment distinguishes cached results from checks performed on this run.

Compare assessments of the **same project**. An issue can be new, existing, resolved or reappeared on a later scan; a missing observation due to incomplete coverage is not a fix. The scanner's observation, the developer's disposition and remediation progress are separate. See [reporting and comparison](REPORTING.md) and [history reconciliation](STORE-RECONCILIATION.md) for the detailed rules.

For performance investigations, `--max-workers` controls scanner concurrency (default 4, range 1–8); `--scan-timeout` sets the overall budget in seconds (default 600). The [benchmark notes](../BENCHMARKS.md) distinguish cold scans, cached scans and incremental work.
