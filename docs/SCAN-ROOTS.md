# Scan Roots — Default-Deny Path Confinement (Phase 9 §6)

Scan targets are local directories the server hands to the CLI (and
its scanners) to read. Before Phase 9, `VULNORA_SCAN_ROOTS` was an
*optional* allowlist: unset, any directory except a small denied list
was scannable. That is now **default-deny**. Implementation:
`server/app.py` (`_scan_roots`, `_check_target`, `_is_within`).
Tests: `tests/test_scan_roots.py` (25 tests).

## The rule

| `VULNORA_SCAN_ROOTS` | Effective roots |
|---|---|
| Unset | **The user's home directory only** (`Path.home()`, resolved) |
| Set to one or more paths | Exactly those paths, resolved |
| Set but empty / whitespace-only | Misconfigured → every scan target is rejected with 500 |
| Set with an entry that does not exist or is not a directory | Misconfigured → every scan target is rejected with 500 |

Roots are never silently expanded: a bad entry fails the whole
configuration loudly (500 `scan roots misconfigured`, details in the
server log) instead of being dropped, because a silently dropped
entry would make the operator believe a path is allowed when it is
not — or believe a path is forbidden when it was meant to be
allowed. Multiple roots are separated with `os.pathsep` (`:` on
Linux).

## What is always denied, even inside a root

- `/etc`, `/proc`, `/sys`, `/dev`, `/root` (system directories).
- `$HOME/.ssh`, `$HOME/.gnupg`, `$HOME/.aws` — directories holding
  private keys and cloud credentials. Scanning `$HOME` itself is
  NOT allowed: it contains these directories by path, so a scan
  target there would hand scanner output — and the redaction
  pipeline — material that must never be read at all. `$HOME`
  remains the default root BOUNDARY (subdirectories under it are
  scannable); only a target that contains, or lies within, a denied
  directory is refused.
- **A target that *contains* a denied directory is denied too (H2
  fix).** The old rule only rejected a target *inside* a denied
  directory, so scanning `$HOME` passed while the scanners then
  read the whole home tree including `$HOME/.ssh`. The check is
  unconditional on paths, not existence-based: a denied directory
  that does not exist yet is still denied, because the sandbox
  bind-mount is a live view — a credential directory created
  mid-scan would become visible to the scanner. A merely similar
  name is never enough (canonical containment on resolved paths).
  The sandbox/CLI layers enforce the same rule independently
  (`sandbox.find_denied_dir`); the server endpoint enforces it here
  and again at job execution time (the `_run_scan_job`
  re-validation calls the same validator).

## Validation algorithm (`_check_target`)

Applied to every scan target, in this order. All checks run against
the **resolved** path — never a string prefix, never frontend
validation (the API rejects a disallowed path sent directly over
HTTP; the dashboard path picker is convenience only).

1. **Shape**: non-empty string; length ≤ 4096 chars; no NUL byte.
2. **Windows shapes rejected**: `^[A-Za-z]:[\\/]` and leading `\\`
   (drive / UNC). Linux-first behaviour: a Windows path resolved
   against the server cwd would land somewhere surprising, so it is
   rejected outright rather than interpreted.
3. **Canonicalisation**: `Path(raw).expanduser().resolve()` — `~`
   expansion, `.`/`..` elimination, and symlink resolution,
   including nested symlinks, by the filesystem itself.
4. **Existence / kind**: must exist and be a directory
   (`is_dir()` after resolution — a broken symlink, a file, or a
   missing path all fail here).
5. **Denied list**: the resolved target must not be inside any
   denied directory (canonical containment, step 6's comparison) —
   and no denied directory may be inside the resolved target either
   (the H2 contains-rule: scanning an ancestor of a denied directory
   reads that directory). The contains-rule is unconditional on
   paths: a denied directory that does not exist yet is still
   denied (the sandbox bind-mount is a live view).
6. **Roots**: the resolved target must be equal to, or inside, at
   least one resolved root. Containment is `path == root or root in
   path.parents` on resolved `Path` objects — `/home/user2` is not
   inside `/home/user`, which a string-prefix check would get wrong.
7. **Errors**: a bad target is 400 (`not a directory`, `scan target
   not allowed`, `scan target outside allowed roots`, `windows paths
   are not supported`, `scan target path too long`); a misconfigured
   roots allowlist is 500. PATCH handlers map a failed target check
   to 403 `project_path_not_permitted` (pre-existing behaviour).

The same validator guards `POST /api/scans`, `POST
/api/assessments/{aid}/import`, and the project-path check at the
start of both PATCH handlers (disposition and remediation state),
which re-derive the project path from the stored assessment.

## TOCTOU treatment

Validation happens **twice**:

- **At the API endpoint**, before a job is created — a bad path never
  creates a job.
- **At job execution time** (`_run_scan_job` re-calls
  `_check_target` immediately before running the CLI) — a target
  that became disallowed between the POST and the worker starting
  (roots changed, directory replaced by a symlink, directory
  deleted) fails the job with `scan target no longer permitted`
  instead of being scanned. The CLI is never invoked in that case
  (tested).

What is **not** protected: a symlink swap *during* the scan itself.
Between the worker's re-validation and the scanners reading the
tree, a malicious local actor that can rewrite the target directory
could redirect reads. Closing that needs the isolation workstream's
sandbox (mount namespace / read-only bind of the resolved tree at
scan start — see `docs/THREAT-MODEL.md`). The endpoint hardening is
deliberately backend-agnostic: it assumes no sandbox yet and
documents the gap rather than pretending the re-validation closes it.

## Configuration for development and tests

- **Fixtures** live under the repo (`~/workspace/vulnora/fixtures/`),
  which is inside `$HOME`, so the default configuration permits
  fixture scanning in dev with no setup.
- **Tests** use temp projects under `/tmp` (pytest `tmp_path`),
  which is *outside* `$HOME`: test fixtures must set
  `VULNORA_SCAN_ROOTS` explicitly (the Phase 9 test files do this).
  Pre-existing server tests that create projects under `tmp_path`
  without setting roots will now get 400s on scan/import/PATCH —
  that is the intended breaking change, and those test files need
  their fixtures updated to set roots (integration follow-up, outside
  this workstream's ownership).
- **Recommended dev value**: `VULNORA_SCAN_ROOTS=$HOME/workspace`
  (or the repo path) — narrower than the `$HOME` default, still
  covering the fixtures.
- Relative root entries are resolved against the server process's
  cwd; prefer absolute paths. A root entry that is itself a symlink
  is resolved once at parse time, so the resolved root is what
  targets are compared against.
