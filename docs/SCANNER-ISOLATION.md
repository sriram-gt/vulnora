# Scanner Isolation (Phase 9 §4)

Every third-party scanner binary — Gitleaks, Semgrep, Trivy, OSV-Scanner —
runs inside a **bubblewrap (`bwrap`) sandbox**. The sandbox is the
enforcement layer for the Phase 9 threat model: a scanner binary, or a
malicious project crafted to exploit a scanner, must not be able to read
anything outside the scanned project, write into the repository, reach
the network, escape through symlinks, exhaust host resources, or
escalate privileges.

Implementation: `cli/vulnora_cli/sandbox.py` (configuration, probe,
seccomp filter, cache-directory policy) wired into
`cli/vulnora_cli/scanners.py` (runner gates, `_run` wrapping, timeout
kill). Tests: `tests/test_isolation.py` (adversarial, runs the real
sandbox).

## Backend chosen: bubblewrap

**Chosen backend: bubblewrap (`bwrap` 0.9.0).** Alternatives considered:

- **Docker / Podman:** absent on this VM, and a container runtime would
  add a daemon, image management, and a socket that is itself a
  privilege-escalation vector. Rejected.
- **`firejail`:** absent. Rejected.
- **`unshare(1)` + manual mounts:** possible, but re-implements what
  bwrap already does (mount setup, user-namespace mapping, `--die-with-parent`,
  seccomp loading) with more room for error. Rejected.
- **bubblewrap:** present, purpose-built for exactly this (unprivileged
  sandboxing via user namespaces), no daemon, single static-ish binary,
  already used by Flatpak. Chosen.

### Verified on this VM (2026-12-01)

- `bwrap 0.9.0`, `unshare` (util-linux 2.39.3), `prlimit`, `systemd-run`:
  present. `docker`, `podman`, `firejail`: absent. No container socket
  exists (`/run/docker.sock`, `/var/run/docker.sock` both absent).
- Running as root (uid 0). Unprivileged user namespaces enabled
  (`/proc/sys/kernel/unprivileged_userns_clone=1`).
- `--unshare-net` **without** `--unshare-user` deterministically fails
  (`loopback: Failed RTM_NEWADDR: No child processes`, 3/3). **With**
  `--unshare-user --uid 65534 --gid 65534` it works 3/3. The network
  namespace is therefore always paired with a user namespace.
- `bwrap --proc /proc` fails on this VM (`Can't mount proc on
  /newroot/proc: Operation not permitted` — the proc mount is attempted
  after the uid switch, when the capability is gone). The sandbox hides
  the host procfs with `--tmpfs /proc` instead.
- As an **unprivileged user** (`nobody`), `--unshare-net` fails
  (`loopback: Failed RTM_NEWADDR: Operation not permitted`) and
  `/etc/subuid` does not exist. On this VM the sandbox therefore only
  works when the CLI runs as root. This VM runs nested inside another
  user namespace, so the non-root failure may be an artifact of the
  environment rather than a general limitation — but the probe is the
  arbiter either way (see Fail-closed below).

## Exact sandbox configuration

Per scanner invocation (see `Sandbox._bwrap_argv` in `sandbox.py`):

| Aspect | Configuration |
|---|---|
| Namespaces | `--unshare-user --uid 65534 --gid 65534 --unshare-pid --unshare-ipc --unshare-uts --unshare-net --unshare-cgroup-try --hostname vulnora-sandbox` |
| Process | `--die-with-parent --new-session --cap-drop ALL` |
| Devices | `--dev /dev`, then `--size 64M --tmpfs /dev/shm` (shm capped) |
| Proc | `--tmpfs /proc` (host procfs hidden; `--proc` does not work here) |
| Hidden host dirs | `--tmpfs` over `/home /root /tmp /sys /srv /mnt /media /opt /run` |
| `/etc` | `--tmpfs /etc` + `--ro-bind-try` of only: `passwd, group, hosts, resolv.conf, nsswitch.conf, localtime, ssl/certs` |
| System binds (ro) | `/usr /lib /lib64 /bin` |
| Vulnora tooling (ro) | `<repo>/tools`, `<repo>/.venv`, `<repo>/rules` (`--ro-bind-try`) |
| Caches (ro, only if present) | Trivy cache dir, OSV `osv-scalibr/` and `osv-scanner/` subdirs |
| Project | `--ro-bind <project> <project>` (same path, so scanner-reported paths match host paths) |
| Writable | `--bind <report-dir> <report-dir>` (per-scanner report dir only), `--size 512M --tmpfs /sandbox/scratch` |
| Environment | `--clearenv` + allow-list only (see below) |
| Seccomp | denylist filter via `--seccomp <fd>` when libseccomp is available (see below) |
| Resource limits | `prlimit` inside the sandbox (see below) |

### User / privilege model

- The scanner runs as **uid/gid 65534 (`nobody`)** inside a user
  namespace that maps **only that one uid** (`uid_map: 65534 0 1`).
  Capabilities inside are **zero** (verified via `capget`:
  effective/permitted/inheritable all `0`), even without `--cap-drop`;
  `--cap-drop ALL` is applied as defense-in-depth.
- **No-new-privileges semantics:** the user namespace strips all
  capabilities, and the scanner can never regain them: there is no
  setuid binary reachable inside the sandbox (no host binaries outside
  the read-only system binds), `bpf`/`ptrace`/`unshare`/`setns` are
  blocked by seccomp, and the mount namespace prevents remounting
  anything read-write. What this does **not** do: it does not make the
  scanner unable to read files that are world-readable (that is what
  the mount hiding is for), and it does not protect the host from a
  kernel vulnerability — it is a containment layer, not a proof.
- **Overflow-uid gotcha (verified):** because the user namespace maps
  only uid 65534, every host file owned by uid 0 **appears owned by
  the sandboxed user**. Binding the whole of `/etc` read-only therefore
  made `/etc/shadow` (mode 640, root-owned) readable inside the sandbox
  — including through a symlink inside the project. That is why `/etc`
  is a tmpfs carrying only the whitelisted non-secret files. The same
  reasoning applies to every bind: only bind directories whose
  root-owned files are safe for the sandboxed user to read.
- The report directory is bound read-write so the scanner can write
  its report and the host can read it back. The directory is created by
  the host (mode 0700, host-root-owned) and appears owned by the
  sandboxed user under the uid mapping above; the probe verifies the
  write path end-to-end, so a platform where the mapping differs fails
  closed instead of silently producing no report.

### Filesystem restrictions

- The project is **read-only**. A write attempt fails with
  `Read-only file system`, including writes through a symlink inside
  the project (the target is outside the project bind and invisible).
- Host home, `~/.ssh`, `/root`, host `/tmp`, `/opt`, `/srv`, `/mnt`,
  `/media`, `/run`, `/sys`, and the host procfs are hidden by tmpfs
  mounts. Directory *names* of mount points can leak (e.g. the
  intermediate directories created for the tool binds are visible as
  empty directories); their contents are not.
- Only two writable locations exist: the report directory (one per
  scanner run, deleted after the run) and the 512 MB tmpfs scratch dir
  (`/sandbox/scratch`, also `HOME` and `TMPDIR` inside the sandbox).
- Scanner caches are bound **read-only** and only when present on the
  host. No host home, no `~/.ssh`, no cloud credentials, no Docker /
  container socket (none exists on this VM) are ever bound.

### Denied scan roots (H2)

The sandbox binds the whole project tree read-only at its own path, so
a scan root that *contains* a sensitive directory would bind that
directory along with the project — hiding `/home` with a tmpfs cannot
help, because the project bind comes after it and re-exposes the tree.
Scanning `$HOME` (the default scan root) would therefore bind `~/.ssh`,
`~/.gnupg` and `~/.aws` into the sandbox. The fix is refusal, in two
layers, both using the same denied list:

| Denied directory | Why |
|---|---|
| `/etc`, `/proc`, `/sys`, `/dev`, `/root` | System directories; scanning them hands the scanner host secrets and kernel interfaces |
| `$HOME/.ssh`, `$HOME/.gnupg`, `$HOME/.aws` | Private keys and cloud credentials |

- **Sandbox layer** (`sandbox.denied_dirs()`, `find_denied_dir()`,
  `denied_root_reason()`): `Sandbox.for_root` refuses — `available ==
  False` with a reason naming the denied directory — any root that
  **contains** a denied directory (denied == root, or denied under
  root) **or lies within** one (root == denied, or denied is an
  ancestor of root). The check is on resolved paths, so a denied
  directory that does not exist yet is still denied, and a symlinked
  `$HOME` still denies the real location. `run_all_scanners` builds
  its sandbox through `for_root`, so a bypassed CLI check still fails
  the scanners closed to `unavailable`.
- **CLI layer** (`__main__.cmd_scan`): the same check runs before any
  scan work (before the cache is created, before discovery) and
  rejects the target with exit 2 and an error naming the denied
  directory.
- **Server layer** (`server/app.py` `_denied_dirs()` /
  `_check_target`): mirrors the same list and rejects a target that
  lies *within* a denied directory. The ancestor (contains) direction
  is enforced by the CLI/sandbox layers above, which the server
  invokes for the actual scan.

Hiding the denied subdirectories inside an otherwise-allowed root was
considered and rejected: a scanner could still reach them through a
symlink or a path inside the project. Refusing the root is the only
posture that does not depend on the scanner's cooperation. Verified by
`tests/test_isolation.py`: `test_sandbox_refuses_root_containing_denied_dir`
and `test_cli_scan_rejects_ancestor_containing_denied_dir`
(H2 reproduction: `Sandbox.for_root(Path("/home/hatch")).run(...)` could
previously `ls .ssh/` and read `id_ed25519`; now `for_root` refuses
and `cmd_scan` exits 2 before scanning).

### Environment

`--clearenv`, then only:

```
PATH=/usr/bin:/bin
HOME=/sandbox/scratch
TMPDIR=/sandbox/scratch
LANG=C.UTF-8
LC_ALL=C.UTF-8
TRIVY_TEMP_DIR=/sandbox/scratch
TRIVY_CACHE_DIR=<host trivy cache>        # only when the DB is present
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=<host OSV cache root>  # only when offline DBs are present
```

No proxy variables are passed (the sandbox has no network, and proxy
URLs on this VM carry credentials — `--clearenv` is what keeps them out
of the scanner's environment). No API keys, tokens, or secrets of any
kind are passed. (Unsandboxed/unsafe mode is the only path where
proxy variables reach a scanner at all, and there `_run` strips
userinfo — `http://user:pass@proxy` becomes `http://proxy` — before
passing them through, so proxy credentials never reach a scanner
process; review fix L3. The API token is never passed in either mode.)

### Seccomp

A **denylist** filter (default ALLOW) built at runtime with libseccomp
(via ctypes; `sandbox._build_seccomp_bpf_bytes`) and loaded with
`bwrap --seccomp <fd>`. Denied syscalls return EPERM:

```
mount umount2 pivot_root chroot
init_module finit_module delete_module reboot swapon swapoff
kexec_load kexec_file_load
open_by_handle_at name_to_handle_at
add_key keyctl request_key
ptrace process_vm_readv process_vm_writev
bpf perf_event_open userfaultfd
io_uring_setup io_uring_enter io_uring_register
unshare setns
acct sethostname setdomainname clock_settime settimeofday adjtimex
lookup_dcookie nfsservctl quotactl
move_pages migrate_pages mbind get_mempolicy set_mempolicy
```

The filter is generated fresh per process (cached bytes; a fresh memfd
per sandboxed run, because bwrap reads the fd to EOF). It was verified
against all four scanners (they all still run) and against a ptrace
probe (returns EPERM). Seccomp is defense-in-depth: if libseccomp is
absent or the filter cannot be loaded, the sandbox still runs and the
probe records `seccomp_available=False`.

### Resource limits (prlimit, inside the sandbox)

| Limit | Value | Notes |
|---|---|---|
| CPU | 600 s soft / 660 s hard | Phase 2 value, unchanged |
| File size | 100 MB soft / 101 MB hard | Phase 2 value; a writer is killed by SIGXFSZ at exactly 100 MB (verified) |
| Open files | 256 / 256 | Phase 2 value, unchanged |
| Address space | 8 GiB / 8 GiB | New in Phase 9. 4 GiB was tried first and **broke Gitleaks**: its wazero WASM engine reserves a 4 GiB virtual region up front, so the cap must exceed 4 GiB plus the Go runtime. 8 GiB runs Gitleaks and Trivy (1.85 GiB mmap'd DB). AS is virtual, not resident — it bounds a runaway allocator without capping legitimate mappings. |
| Processes | 128 / 128 | New in Phase 9. Semgrep's workers fit comfortably; a fork bomb fails at the cap (verified: fork fails at ~14 children under a 16-process cap in the probe harness). |

The legacy unsandboxed path keeps the Phase 2 limits (CPU / fsize /
nofile) unchanged; `--as` and `--nproc` apply only inside the sandbox,
because on the legacy path `nproc` would count the operator's own
processes.

## Network policy: default NO network

Every sandboxed scanner runs with `--unshare-net` and the loopback
interface down. Connect attempts fail (loopback: connection refused;
external: operation not permitted). No scanner gets proxy variables.

| Scanner | Network | Justification |
|---|---|---|
| Gitleaks | None | Pure local file scan (`--no-git`). Verified sandboxed. |
| Semgrep | None | Local rules, `--metrics off --disable-version-check`. Verified sandboxed. |
| Vulnora-check | n/a (pure Python, not a binary; runs in-process, not sandboxed) | Local file reads only. |
| Trivy | None (cached DB only) | Runs with `--skip-db-update --skip-java-db-update` against the host-cached DB bound read-only (`TRIVY_CACHE_DIR`). **Fail closed:** if the DB file is absent, Trivy is marked `unavailable` with provisioning instructions instead of downloading. Provision on the host with `trivy fs --download-db-only <dir>` (also `--download-java-db-only` for the Java DB). A stale DB is an operator concern: re-run the download to refresh it; the sandbox never updates it. |
| OSV-Scanner | None (offline DBs only) | Runs with `--offline-vulnerabilities` (never `--download-offline-databases`) against pre-provisioned offline DBs (`$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/<ecosystem>/all.zip`, or the older `osv-scanner/` layout). **Exception — no offline DBs on this VM:** the OSV DB host (`storage.googleapis.com`, `gs://osv-vulnerabilities`) is blocked by the egress proxy (HTTP 403, verified twice 2026-12-01), so the DBs cannot be provisioned here at all. Sandboxed OSV is therefore `unavailable` on this VM and every full scan is partial (CLI exit 3). This is the documented fallback, not a silent degradation: the assessment says so, and the finding total is preserved by the L2 canonical merge (OSV's CVEs reunite with Trivy's). On a host where the DB host is reachable, provision with `osv-scanner scan source --offline-vulnerabilities --download-offline-databases -r <any project>` or copy `<ecosystem>/all.zip` files from `gs://osv-vulnerabilities` into the cache directory. **Unrestricted network for OSV was considered and rejected** — it would not be isolation. |

## Fail-closed semantics (§4.6)

- `sandbox.probe_sandbox()` runs the **real** bwrap with the **real**
  mount/namespace/env configuration and verifies: uid/gid are 65534,
  a host sentinel file is invisible, `/etc/shadow` is invisible,
  `/root` is empty, the scratch dir is writable, the project is
  read-only, and a loopback connect is refused. The probe result is
  cached per process. A second probe verifies the seccomp filter loads
  and actually denies `ptrace`.
- If bwrap is missing, unhealthy, or the probe fails, **no scanner
  binary is executed**: each binary scanner returns
  `unavailable` with the probe reason, the assessment is partial
  (CLI exit 3), and the scan is never reported clean. The pure-Python
  `vulnora-check` still runs (it does not execute a third-party binary).
- A scanner report over 20 MB is rejected as `invalid_output` without
  being read (`REPORT_MAX_BYTES`); stdout/stderr caps from Phase 2
  (20 MB / 5 MB) still apply — and since the review fix (M2) they are
  now enforced INCREMENTALLY, not after the fact: `_run` drains both
  streams on reader threads and kills the process group the moment
  either stream passes its cap, so a spewing scanner cannot OOM the
  CLI by filling the buffer first (a 300 MB spew now peaks at ~73 MB
  RSS instead of ~920 MB; `rc=-3`, `'output too large, truncated'`).
  The old post-hoc length check remains as a safety fallback.
- The sandbox gate runs first in every runner, including OSV
  (review fix L2): a broken sandbox + no lockfile now reports OSV
  `unavailable`, not `not_applicable`.
- Process-group kill on timeout is preserved and extended: a sandboxed
  scanner runs under bwrap with `--new-session`, so it is a session
  leader in its own process group; `_kill_process_group` now also kills
  bwrap's direct children's process groups (plus `--die-with-parent`
  as a backstop). Verified: a sandboxed `sleep` tree is fully reaped
  after a 2 s timeout.

### Unsafe mode (dev only)

`VULNORA_UNSAFE_NO_SANDBOX=1` runs scanners **without** the sandbox.
It is never the default, is only honoured when set to exactly `"1"`,
prints a loud warning at the start of every scan, and is never
presented as secure execution. It exists so developers can work on a
machine without a working bwrap; it must never be used on untrusted
repositories. There is no `--no-sandbox` CLI flag (the env gate is the
only bypass, by design).

### The isolation warning

- **CLI:** the old unconditional warning is replaced by a live probe
  result printed at the start of every scan (`sandbox_summary()` in
  `__main__.py`): sandbox active (with seccomp state), sandbox
  unavailable (with the reason — scanners will fail closed), or unsafe
  mode. On this VM the probe passes, so the CLI prints the active line
  and the old warning is gone from CLI output.
- **Dashboard:** the warning text in `web/src/pages/Dashboard.tsx`,
  `Scans.tsx`, and `Settings.tsx` still says isolation is not
  implemented. That text lives in `web/`, which is outside this
  workstream's ownership — **it needs a web-workstream update** to
  reflect the sandbox state (or to be removed once the dashboard reads
  the status from the API). Until then the dashboard warning is stale
  on this VM.

## Supported environments

- **Verified:** this VM — Linux, bwrap 0.9.0, root, unprivileged user
  namespaces enabled, libseccomp present. Full enforcement proven by
  `tests/test_isolation.py` (26 tests, all passing).
- **Expected to work:** any Linux host with bwrap ≥ 0.9.0, user
  namespaces, and (for the nobody mapping as root) either root or a
  subordinate-uid setup for 65534. libseccomp is optional (seccomp
  degrades, namespaces/mounts still enforce).
- **Known not to work:** hosts without bwrap (fail closed); this VM as
  an unprivileged user (loopback setup fails — see above); macOS /
  Windows (no bwrap / user namespaces — out of scope for this phase).

## Known limitations

1. **OSV unavailable on this VM** (no offline DBs; DB host blocked by
   the egress proxy). Every full scan is partial (exit 3) until the
   DBs are provisioned on a host where the DB host is reachable.
2. **Trivy DB staleness** is the operator's responsibility; the
   sandbox never refreshes it.
3. **Non-root use on this VM fails closed** (see above); the probe is
   the arbiter on other hosts.
4. **Seccomp degrades silently-but-visibly** when libseccomp is absent:
   the sandbox still runs, the probe records it, the CLI prints it.
   It is not a failure, but it is a weaker posture.
5. **Directory names of mount points can leak** (empty intermediate
   directories for the tool/project binds are visible); contents are not.
6. **`/dev/shm` is capped at 64 MB** and the scratch tmpfs at 512 MB;
   a scanner that legitimately needs more scratch will fail rather
   than spill onto the host.
7. **The CLI itself is not sandboxed** — discovery, checks, history,
   cache, and report rendering run as the CLI user, as before. The
   sandbox confines the third-party scanner binaries, which is the
   Phase 9 §4 scope. A malicious project could still affect CLI-side
   parsing through scanner *output* (which is validated and redacted
   before use); that is a separate concern.
8. **A kernel vulnerability is out of scope** — namespaces, mounts,
   and seccomp are containment, not a proof of isolation.
9. The dashboard warning text is stale until the web workstream
   updates it (see above).
10. `/tmp` on this VM is a 512 MB tmpfs against the 500 MB pre-flight
    floor; tests lower it with `VULNORA_MIN_TMP_MB` (pre-existing,
    unrelated to the sandbox, but it bites real-scan tests when pytest
    scratch accumulates — the isolation tests clean up their fixture
    copies and large files for this reason).
