# Dependency & Scanner Binary Integrity (Phase 9)

How Vulnora makes sure the code it executes — scanner binaries and the
Semgrep pip install — is the code it intends to execute. Nothing here
is trusted because it happens to be sitting in `tools/` or in a venv:
every binary is verified before it runs, and every install that
matters is hash-checked.

## 1. Scanner binaries: what is pinned

| Scanner | Version | Location | Verified |
| --- | --- | --- | --- |
| gitleaks | 8.30.1 | `tools/gitleaks` (+ `tools/gitleaks.tar.gz`) | ✅ verified |
| trivy | 0.76.2 | `tools/trivy` (+ `tools/trivy.tar.gz`) | ✅ verified |
| osv-scanner | 2.7.1 | `tools/osv-scanner` (bare binary, no archive) | ✅ verified |
| semgrep | 1.79.0 | pip package in the venv (no `tools/` binary) | ✅ verified (see §4) |

All four were verified on 2026-12-01 against vendor-published
checksums. **Nothing is unverified.** If a future binary cannot be
verified from a trusted source, it is recorded `"status":
"unverified"` in the manifest and the scanner is refused at runtime
(see §3) — never silently trusted.

## 2. Checksum provenance (authoritative sources only)

Checksums were taken from the vendors' own release checksum files —
never invented, never copied from a blog or a mirror:

| Scanner | Provenance URL (checksum file) |
| --- | --- |
| gitleaks 8.30.1 | https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt |
| trivy 0.76.2 | https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_checksums.txt |
| osv-scanner 2.7.1 | https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_SHA256SUMS |
| semgrep 1.79.0 | https://pypi.org/project/semgrep/1.79.0/ (per-artifact hashes in `requirements-semgrep-hashed.txt`) |

### Verification commands run (2026-12-01)

```bash
# 1. Fetch the vendor checksum files
curl -sL -o gitleaks_checksums.txt \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt
curl -sL -o trivy_checksums.txt \
  https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_checksums.txt
curl -sL -o osv_SHA256SUMS \
  https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_SHA256SUMS

# 2. Hash what is on disk
sha256sum tools/gitleaks tools/gitleaks.tar.gz tools/trivy tools/trivy.tar.gz tools/osv-scanner

# 3. Compare (all matched):
#    gitleaks.tar.gz  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
#                     == published gitleaks_8.30.1_linux_x64.tar.gz
#    trivy.tar.gz     bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
#                     == published trivy_0.76.2_Linux-64bit.tar.gz
#    osv-scanner      fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
#                     == published osv-scanner_linux_amd64
#    gitleaks binary  88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509
#    trivy binary     6a972c69606c7b3ea4c6bdcc6fc9332ea9ad38381624310c1e85cc77345909f3
#    (both extracted-binary hashes were obtained by extracting the
#    verified archives in /tmp and comparing; they match tools/ exactly)

# 4. Versions reported by the binaries themselves
./tools/gitleaks version        # 8.30.1
./tools/trivy --version         # Version: 0.76.2
./tools/osv-scanner --version   # osv-scanner version: 2.7.1
.venv/bin/semgrep --version     # 1.79.0
```

### Verification unit: archive or extracted binary?

**The extracted binary is the verification unit** — it is what gets
executed, so it is what the runtime check hashes
(`binary_sha256` in the manifest). The archive hash is the *vendor
anchor*: the vendor publishes checksums for the archive, not for the
file inside it, so the chain is archive-hash (vendor) → extract →
binary-hash (recorded) → runtime re-hash of the binary. For
osv-scanner there is no archive: the vendor publishes the bare
binary's hash directly, so archive hash and binary hash are the same
value. The manifest records both hashes plus the source URL for each.

## 3. Runtime verification (fail-closed)

`cli/vulnora_cli/integrity.py` is the single place that knows about
checksums. `cli/vulnora_cli/scanners.py` calls it from each runner
(gitleaks, semgrep, trivy, osv-scanner) **before the binary is
executed** — one small delimited block per runner
(`# --- Phase 9 integrity gate (BEGIN) ---` … `(END) ---`).

Check order per binary scanner:

1. Manifest present and readable — if `tools/checksums.json` is
   missing or corrupt, nothing can be verified: **fail**.
2. Manifest has an entry for this scanner — no entry: **unverified,
   fail**.
3. Entry is marked `"status": "verified"` — anything else
   (`"unverified"`, …): **fail**.
4. The file on disk hashes to `binary_sha256` — mismatch: **fail**.
   A different version, a tampered binary, or a different executable
   at the expected path all fail here, because their hashes differ.
5. Only after the hash matches is the binary executed at all — for a
   `--version` / `version` probe whose output must contain the pinned
   version string. This is a second, independent assertion.

A failed check returns `ScannerResult(status="unavailable",
detail="integrity check failed: <reason>")`. That flows into the
assessment's `scanner_status` exactly like a missing scanner, so an
integrity failure is visible in scan output as e.g.
`unavailable: integrity check failed: trivy checksum mismatch:
expected …, got …; the binary at this path is not the pinned
release — it will not be executed`. There is **no fallback**: no
other binary, no other path, no PATH lookup is tried after a failed
check, and there is **no bypass flag or environment variable** that
disables the check.

Two deliberate, documented behaviours:

- **Semgrep** is a pip package, not a `tools/` binary. Its runtime
  check (`verify_semgrep`) asserts the installed distribution
  version is exactly the pinned one; install-time trust comes from
  the hash-checked requirements file (§4). The entry-point script
  itself is not hashed — its bytes (shebang, venv path) legitimately
  differ per install.
- **A resolved path that does not exist** reports `not_found` with
  `ok=False`, and the runner reports the scanner `unavailable` with
  an integrity reason. `ok` means "verified safe to execute" and a
  missing file was not verified, so no caller may treat `ok` as
  permission to execute whatever appears at the path later (TOCTOU).
  In production `resolve_tool` only returns existing, executable
  files, so every real binary is hash-checked.

The same rule covers the cache. `cli/vulnora_cli/cache.py` used to
probe scanner versions (`gitleaks version`, `trivy version`, …) from
`build_cache_keys` before any runner — and therefore before any
integrity check — so a substituted binary was executed once just to
learn its version. The version cache now verifies first
(`verify_scanner_tool`, hash before probe) and reuses the version
the verification itself confirmed, so a good binary is not executed
twice; an unverified binary yields version `None` ("unknown" in the
cache key) without being run. The Trivy DB-metadata fallback
(`trivy version`) is gated the same way. The size+mtime fast path in
`versions.json` is unchanged: a binary substituted with matching
size+mtime returns the cached version without being re-executed —
the runner's own gate still refuses to run it, so this can only ever
serve a stale key, never execute a substituted binary.

Cached results bypass the check only in the sense that a cache hit
does not re-execute the scanner — and only `ok` results are ever
cached, so a cached result was produced by a verified run.

### What "unverified" means

A scanner is *unverified* when no trusted checksum backs it: no
manifest entry, an entry not marked `verified`, or a checksum that
could not be traced to a vendor release file. Unverified is a
runtime refusal, not a warning: the scanner is reported
`unavailable` and its findings are absent (the assessment is
partial, never silently complete). To clear it, do the update
process below — never edit a checksum by hand to make a mismatch go
away. A mismatch means the binary is not the pinned release: report
it, quarantine the file, and re-install from the vendor release.
Do NOT modify, patch, or "fix" a binary in `tools/`.

## 4. Hash-checked pip installation (Semgrep path)

The Semgrep dependency path is installed with per-artifact SHA-256
hashes:

- **Input:** `requirements-semgrep.in` — `semgrep==1.79.0` only.
- **Locked file:** `requirements-semgrep-hashed.txt` — 31 packages
  (semgrep + its full transitive closure), every entry `==`-pinned
  with one `--hash=sha256:…` per downloadable artifact, generated
  with pip-tools 7.7.0:
  ```bash
  python3 -m venv /tmp/venv-tools
  /tmp/venv-tools/bin/pip install pip-tools
  /tmp/venv-tools/bin/pip-compile --generate-hashes \
      --output-file=requirements-semgrep-hashed.txt requirements-semgrep.in
  ```
- **Hardened install** (verifies every downloaded artifact):
  ```bash
  python3 -m venv .venv
  .venv/bin/pip install --require-hashes -r requirements-semgrep-hashed.txt
  ```
  Verified 2026-12-01 in a scratch venv: install succeeds,
  `semgrep --version` reports `1.79.0`. A requirements file without
  hashes is refused by pip in this mode (`Hashes are required in
  --require-hashes mode…`, exit 1), and a corrupted hash is refused
  with `Expected sha256 … / Got …` (exit 1) — both behaviours are
  covered by `tests/test_integrity.py`.

### Which install path to use when

| Path | Command | When |
| --- | --- | --- |
| Default dev flow (unchanged) | `pip install -r requirements.txt` | Everyday development. Unchanged by Phase 9; `requirements.txt` still lists `semgrep>=1.100` and the rest of the dev deps. |
| Hardened path | `pip install --require-hashes -r requirements-semgrep-hashed.txt` | Any install whose integrity matters: CI, release builds, a fresh machine, after any doubt about the venv. Covers the Semgrep closure only; install the remaining dev deps from `requirements.txt` as usual. |

The hardened file pins the versions that were installed and
working at generation time (they matched the dev `.venv` exactly:
semgrep 1.79.0, attrs 26.1.0, requests 2.34.2, …). It does not
replace `requirements.txt` and does not change `pyproject.toml`.

### Upgrade process (pip)

1. Bump the pin in `requirements-semgrep.in` (e.g.
   `semgrep==1.80.0`).
2. Re-run the `pip-compile --generate-hashes` command above.
3. Review the diff to `requirements-semgrep-hashed.txt` (version
   bumps should be explicable; unexpected new packages are a red
   flag).
4. Verify in a scratch venv with `--require-hashes` (command
   above) and confirm `semgrep --version`.
5. Update the `semgrep` entry's `version` in
   `tools/checksums.json` to match, and run
   `pytest tests/test_integrity.py`.

## 5. Update process (scanner binaries)

1. Pick the new version. Download the release archive/binary from
   the vendor's GitHub release page (links in §2, with the new
   version substituted) — never from a mirror.
2. Fetch the release's checksum file and verify the download:
   `sha256sum <archive>` must equal the published value.
3. Extract (gitleaks/trivy) into `tools/`, replacing the old
   binary; record the extracted binary's `sha256sum` too.
4. Update the scanner's entry in `tools/checksums.json`: `version`,
   `artifact`, `artifact_sha256`, `binary_sha256`, and the
   `artifact_source` URL. Keep `"status": "verified"` only if steps
   1–3 all passed; otherwise set `"status": "unverified"` and say
   why in the commit/PR.
5. Run `pytest tests/test_integrity.py` — `verify_all` must report
   all four scanners `ok`. Also re-run the targeted runner tests
   (`tests/test_identity.py`, `tests/test_cache.py::test_gitleaks_ignores_vulnora_managed_files`).

## 6. Tests

`tests/test_integrity.py` (21 tests, all passing 2026-12-02):

- correct binary checksum passes; all four real scanners verify
- modified binary (one byte flipped in a COPY) fails with
  `mismatch` / "checksum mismatch … will not be executed"
- missing checksum entry → `missing`, fail-closed
- manifest entry marked `unverified` → rejected
- missing/corrupt manifest → `manifest_missing`, fail-closed
- incorrect version (hash matches, version probe disagrees) →
  `version_mismatch`
- unexpected executable at the expected path (`/bin/true`, and the
  genuine trivy binary in gitleaks' place) → rejected
- missing binary → `not_found` with `ok=False` (L5: `ok` means
  "verified safe to execute"); same through the dispatcher, including
  a `None` tool path; a runner whose binary vanishes before the gate
  reports `unavailable` with an integrity reason
- semgrep installed version matches the pin; wrong pin → rejected
- runner level: tampered binary via `$VULNORA_TOOLS` → scanner
  `unavailable` with `integrity check failed: …`, and the binary is
  never executed (a stubbed `_run` would raise); a failed gate
  cannot crash the runner; a verified binary still runs normally
- pip: the locked file is fully pinned (31 packages) and every
  entry carries hashes; installing without hashes is refused;
  a corrupted artifact hash is refused with Expected/Got; correct
  hashes install (dry-run) cleanly.

`tests/test_cache.py` additionally covers the version-probe gate
(H1): a fake gitleaks at the resolved path is never executed by
`_VersionCache.get` or `build_cache_keys` (version `None`,
`"unknown"` in the key), and the runner still reports it
`unavailable` with an integrity reason; the `trivy version`
DB-metadata fallback has the same guarantee.

## 7. Known limitations / open items

- **`tools/checksums.json` is tracked via a `.gitignore` exception.**
  `.gitignore` now has `tools/*` plus `!tools/checksums.json`, so the
  manifest (a source file) is committable while the binaries and
  archives stay ignored. Verified with `git check-ignore -v`.
- **Semgrep's PATH fallback is deleted (review fix M3).**
  `run_semgrep` no longer falls back to `shutil.which("semgrep")`
  when `resolve_tool` finds nothing — no trusted semgrep means
  `unavailable`, with no fallback to any other binary or PATH
  location, matching the other three scanners and the
  `resolve_tool` contract.
- **No signature verification.** Checksums prove the bytes match
  the vendor's published release; they do not prove the vendor's
  release itself wasn't compromised (that would need Sigstore /
  cosign verification of the release artifacts). Out of scope for
  Phase 9; the checksum chain is the documented baseline.
- **TOCTOU.** The hash is checked immediately before exec, but a
  binary replaced between the check and the exec would not be
  caught. Mitigation is the narrow window plus the fact that
  `tools/` is operator-controlled, not world-writable.
- **Trivy DB / OSV network data** are not covered here: Trivy's
  vulnerability database is downloaded at scan time and its
  freshness is already handled by the Phase 3 cache key
  (`UpdatedAt`); OSV is a live API. This workstream covers the
  scanner *binaries*, not their data feeds.
