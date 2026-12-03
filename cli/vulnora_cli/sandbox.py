"""Scanner sandbox (Phase 9 §4) — bubblewrap-based isolation for scanners.

Every third-party scanner binary (Gitleaks, Semgrep, Trivy, OSV-Scanner)
runs inside a bubblewrap (``bwrap``) sandbox. The sandbox is the
enforcement layer for the Phase 9 threat model: a scanner binary, or a
malicious project crafted to exploit a scanner, must not be able to

- read anything outside the scanned project (host home, SSH keys,
  cloud credentials, other projects),
- write into the scanned repository,
- reach the network (including loopback services and cloud metadata),
- escape the project through symlinks,
- exhaust host resources, or
- escalate privileges.

Enforcement summary (see docs/SCANNER-ISOLATION.md for the full spec):

- Linux namespaces: user + mount + pid + ipc + uts + net (+ cgroup
  where it works). The network namespace is ALWAYS paired with a user
  namespace: on this VM ``--unshare-net`` without ``--unshare-user``
  deterministically fails (``loopback: Failed RTM_NEWADDR``).
- The scanner runs as uid/gid 65534 (``nobody``) with zero capabilities
  (the user namespace strips them; ``--cap-drop ALL`` is applied too).
- Mounts: the project is bound READ-ONLY at its own path; the host
  filesystem is hidden with tmpfs mounts over /home, /root, /tmp, /sys,
  /srv, /mnt, /media, /opt, /run and /proc; /etc is a tmpfs carrying
  ONLY a whitelist of non-secret files (passwd, group, hosts,
  resolv.conf, nsswitch.conf, localtime, ssl/certs). The ONLY writable
  locations are a size-capped tmpfs scratch dir and the per-scanner
  report directory (bound read-write so the report can be read back).
  Scanner cache directories that a scanner genuinely needs (Trivy DB,
  OSV offline DBs) are bound read-only, and only when present.
- Environment: ``--clearenv`` plus an explicit allow-list. No proxy
  variables, no secrets, no cloud credentials.
- Seccomp: a restrictive denylist filter (built at runtime with
  libseccomp via ctypes; see :func:`build_seccomp_filter`) blocks
  mount/namespace/module/ptrace/bpf/keyring and related syscalls.
  Seccomp is defense-in-depth: if libseccomp is absent or the filter
  cannot be loaded, the sandbox still runs and the probe records
  ``seccomp_available=False``.
- Resource limits: ``prlimit`` inside the sandbox (CPU, file size,
  fd count, address space, process count), consistent with the Phase 2
  limits in scanners.py.

Fail-closed (§4.6): :func:`probe_sandbox` verifies, with a REAL bwrap
run, that the sandbox enforces uid, read-only project, hidden host
files, no network, and a writable scratch dir — at startup and (via the
cached probe) before every scan. If bwrap is missing, unhealthy, or
cannot enforce the restrictions, the scanner is marked ``unavailable``
and the assessment is partial — never clean, never silently
unsandboxed. A scan root that contains (or lies within) a denied
directory (``/etc``, ``/proc``, ``/sys``, ``/dev``, ``/root``,
``~/.ssh``, ``~/.gnupg``, ``~/.aws`` — see :func:`denied_dirs`) is
refused outright (``available == False``) before the probe ever runs:
the sandbox binds the whole project tree, so scanning an ancestor of
``~/.ssh`` would bind the keys along with the project (H2). The only
escape hatch is the dev-only, env-gated unsafe mode
(``VULNORA_UNSAFE_NO_SANDBOX=1``), which is never the default,
is loudly logged, and is never presented as secure execution.

This module imports only the standard library, so scanners.py can
import it without creating a cycle.
"""
from __future__ import annotations

import ctypes
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

# --- Identity -------------------------------------------------------------
SANDBOX_UID = 65534  # nobody
SANDBOX_GID = 65534  # nogroup
SANDBOX_HOSTNAME = "vulnora-sandbox"

# --- Paths inside the sandbox ----------------------------------------------
SCRATCH_DIR = "/sandbox/scratch"
SCRATCH_SIZE_BYTES = 512 * 1024 * 1024  # 512 MB tmpfs for incidental files
SHM_SIZE_BYTES = 64 * 1024 * 1024       # 64 MB cap on /dev/shm

# --- Resource limits (prlimit, applied INSIDE the sandbox) ------------------
# CPU / file-size / fd-count match the Phase 2 limits in scanners.py
# (_limit_prefix). Address space and process count are new in Phase 9:
# AS 8 GiB was verified to run both Trivy (1.85 GiB mmap'd DB) and
# Gitleaks, whose wazero WASM engine reserves a 4 GiB virtual memory
# up front (a 4 GiB cap makes Gitleaks crash at startup — verified
# 2026-12-01); nproc 128 leaves ample room for Semgrep's workers while
# bounding fork bombs. These apply per scanner process tree. AS is
# virtual address space, not resident memory — it bounds a runaway
# allocator without capping legitimate mappings.
LIMIT_CPU = "600:660"
LIMIT_FSIZE = f"{100 * 1024**2}:{100 * 1024**2 + 1024**2}"
LIMIT_NOFILE = "256:256"
LIMIT_AS = f"{8 * 1024**3}:{8 * 1024**3}"
LIMIT_NPROC = "128:128"

# --- Environment allow-list (with --clearenv, ONLY these are set) ----------
# No proxy variables (the sandbox has no network; passing them would also
# leak proxy credentials into the scanner's environment), no secrets.
SANDBOX_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": SCRATCH_DIR,
    "TMPDIR": SCRATCH_DIR,
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "TRIVY_TEMP_DIR": SCRATCH_DIR,
}

# /etc files that are safe to expose (world-readable on the host, no
# secrets). /etc itself is a tmpfs; ONLY these are bound into it. In
# particular /etc/shadow, /etc/gshadow, /etc/ssh and /etc/sudoers* are
# NEVER bound: in a user namespace that maps only one uid, host
# root-owned files appear owned by the sandboxed user, so a whole-/etc
# bind would make root-only files readable (verified 2026-12-01:
# `cat` of /etc/shadow succeeded through a symlink until /etc was
# reduced to this whitelist).
ETC_WHITELIST = (
    "/etc/passwd",
    "/etc/group",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/ssl/certs",
)

# System directories bound read-only (no secrets live in any of them).
SYSTEM_RO_BINDS = ("/usr", "/lib", "/lib64", "/bin")

# Host directories hidden with tmpfs (the sandbox starts from the host
# root filesystem, so anything not covered here stays visible).
HIDDEN_DIRS = ("/home", "/root", "/tmp", "/sys", "/srv", "/mnt",
               "/media", "/opt", "/run")

# --- Unsafe mode ------------------------------------------------------------
UNSAFE_ENV_VAR = "VULNORA_UNSAFE_NO_SANDBOX"
UNSAFE_WARNING = (
    "WARNING: VULNORA_UNSAFE_NO_SANDBOX=1 — scanners are running WITHOUT "
    "sandbox isolation. This mode is for local development only: a "
    "malicious project or scanner can read host files, reach the network, "
    "and write into the repository. NEVER use it on untrusted repositories."
)


def unsafe_mode_enabled() -> bool:
    """True only when the dev-only unsafe-mode env var is set to "1"."""
    return os.environ.get(UNSAFE_ENV_VAR) == "1"


# --- Denied scan roots (Phase 9 H2) ----------------------------------------
# The denied list mirrors server/app.py `_denied_dirs()` /
# `_check_target` (documented in docs/SCANNER-ISOLATION.md): system
# directories that must never be scanned, plus the operator's
# sensitive dot-directories. The server only rejects a target that
# lies WITHIN a denied directory; the CLI/sandbox layer ALSO refuses a
# root that CONTAINS one. The sandbox binds the whole project tree
# read-only at its own path, so scanning $HOME (the default scan root)
# would bind ~/.ssh, ~/.gnupg and ~/.aws into the sandbox along with
# it — the tmpfs hiding over /home cannot help, because the project
# bind comes after it and re-exposes the tree. Refusing the ancestor
# root is the fix; hiding the denied subdirectories inside an
# otherwise-allowed root is not attempted (a scanner could still reach
# them through a symlink or a path inside the project).
DENIED_SYSTEM_DIRS = (Path("/etc"), Path("/proc"), Path("/sys"),
                      Path("/dev"), Path("/root"))
DENIED_HOME_DIR_NAMES = (".ssh", ".gnupg", ".aws")


def denied_dirs() -> list[Path]:
    """The denied list: system dirs plus $HOME/.ssh, .gnupg, .aws.

    Same list as server/app.py `_denied_dirs()` — keep the two in sync
    (see docs/SCANNER-ISOLATION.md). $HOME is resolved, so a symlinked
    home still denies the real location. A home that cannot be resolved
    yields only the system dirs (the system dirs are never dropped).
    """
    denied = list(DENIED_SYSTEM_DIRS)
    try:
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        return denied
    denied.extend(home / name for name in DENIED_HOME_DIR_NAMES)
    return denied


def _is_within(path: Path, root: Path) -> bool:
    """Canonical containment: path == root or root is a parent of path.

    Same comparison as server/app.py `_is_within` — a path comparison
    on resolved paths, never a string prefix (/home/user2 is not inside
    /home/user).
    """
    return path == root or root in path.parents


def find_denied_dir(root: Path) -> Path | None:
    """Return the denied directory that makes `root` unsafe to scan, or None.

    Two directions, both refused:
    - `root` CONTAINS a denied directory (denied == root, or denied is
      under root): scanning would bind the denied directory into the
      sandbox along with the project (H2 — e.g. scanning $HOME binds
      ~/.ssh read-only at its own path).
    - `root` LIES WITHIN a denied directory (root == denied, or denied
      is an ancestor of root): the target itself is a sensitive
      directory (the server-side `_check_target` direction).
    A denied directory that does not exist yet is still denied: the
    comparison is on paths, so a later-created ~/.ssh is covered too.
    """
    try:
        resolved = Path(root).resolve()
    except (OSError, RuntimeError):
        return None
    for denied in denied_dirs():
        if _is_within(denied, resolved) or _is_within(resolved, denied):
            return denied
    return None


def denied_root_reason(root: Path) -> str | None:
    """Human-readable reason when `root` must not be scanned, else None.

    Names the denied directory and the direction (contains / lies
    within) — the CLI prints this verbatim as the rejection error, and
    Sandbox.for_root uses it as its unavailable reason.
    """
    try:
        resolved = Path(root).resolve()
    except (OSError, RuntimeError):
        return None
    denied = find_denied_dir(resolved)
    if denied is None:
        return None
    if _is_within(denied, resolved):
        relation = f"contains the denied directory {denied}"
    else:
        relation = f"lies within the denied directory {denied}"
    return (f"scan root {resolved} {relation}; scanning it would expose "
            f"private credentials to the scanner")


# --- Seccomp filter (denylist, built at runtime with libseccomp) ------------
# Default action is ALLOW; the listed syscalls return EPERM. The list
# targets privilege escalation, persistence, namespace escape, and
# kernel-attack surface — never anything a scanner needs to do its job
# (file I/O, mmap, exec, fork, sockets inside the empty net namespace).
# The filter is verified against the real scanners in tests/test_isolation.py;
# do not extend it without re-running those tests.
SECCOMP_DENY = (
    # Filesystem / mount escape.
    "mount", "umount2", "pivot_root", "chroot",
    # Kernel modules / reboot / swap.
    "init_module", "finit_module", "delete_module", "reboot",
    "swapon", "swapoff", "kexec_load", "kexec_file_load",
    # Handle-based file access (bypasses path checks).
    "open_by_handle_at", "name_to_handle_at",
    # Kernel keyring.
    "add_key", "keyctl", "request_key",
    # Debugging / cross-process memory.
    "ptrace", "process_vm_readv", "process_vm_writev",
    # Kernel attack surface.
    "bpf", "perf_event_open", "userfaultfd",
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    # Namespace escape from inside the sandbox.
    "unshare", "setns",
    # Misc privilege / time / accounting primitives.
    "acct", "sethostname", "setdomainname", "clock_settime",
    "settimeofday", "adjtimex", "lookup_dcookie", "nfsservctl",
    "quotactl", "move_pages", "migrate_pages", "mbind",
    "get_mempolicy", "set_mempolicy",
)

_SCMP_ACT_ALLOW = 0x7FFF0000
_SCMP_ACT_ERRNO = 0x00050000  # OR with the errno (EPERM = 1)


def _build_seccomp_bpf_bytes() -> bytes | None:
    """Build the denylist BPF program with libseccomp; None if unavailable.

    Returns the raw ``struct sock_filter`` array bytes (the format
    ``bwrap --seccomp`` expects), or None when libseccomp is absent or
    the filter cannot be built. Unknown syscall names on this arch are
    skipped, never fatal.
    """
    try:
        lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    except OSError:
        return None
    try:
        lib.seccomp_init.restype = ctypes.c_void_p
        lib.seccomp_init.argtypes = [ctypes.c_uint32]
        lib.seccomp_rule_add.restype = ctypes.c_int
        lib.seccomp_rule_add.argtypes = [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
        lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
        lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
        lib.seccomp_export_bpf.restype = ctypes.c_int
        lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.seccomp_release.argtypes = [ctypes.c_void_p]
        ctx = lib.seccomp_init(_SCMP_ACT_ALLOW)
        if not ctx:
            return None
        try:
            for name in SECCOMP_DENY:
                nr = lib.seccomp_syscall_resolve_name(name.encode())
                if nr < 0:
                    continue  # unknown on this arch/kernel: skip
                if lib.seccomp_rule_add(ctx, _SCMP_ACT_ERRNO | 1, nr, 0) != 0:
                    return None
            fd = os.memfd_create("vulnora-seccomp", 0)
            try:
                if lib.seccomp_export_bpf(ctx, fd) != 0:
                    return None
                os.lseek(fd, 0, os.SEEK_SET)
                return os.read(fd, 1 << 20)
            finally:
                os.close(fd)
        finally:
            lib.seccomp_release(ctx)
    except (OSError, AttributeError):
        return None


_SECCOMP_BYTES: bytes | None | bool = False  # False = not built yet
_SECCOMP_LOCK = threading.Lock()


def _seccomp_bytes() -> bytes | None:
    """Cached seccomp BPF bytes (built once per process)."""
    global _SECCOMP_BYTES
    if _SECCOMP_BYTES is False:
        with _SECCOMP_LOCK:
            if _SECCOMP_BYTES is False:
                _SECCOMP_BYTES = _build_seccomp_bpf_bytes()
    return _SECCOMP_BYTES  # type: ignore[return-value]


def _seccomp_fd() -> int | None:
    """A fresh memfd holding the filter bytes, positioned at offset 0.

    A fresh fd per sandboxed run: bwrap reads the fd to EOF, so sharing
    one fd across parallel runs would hand later runs an empty filter.
    Returns None when no filter could be built.
    """
    data = _seccomp_bytes()
    if not data:
        return None
    fd = os.memfd_create("vulnora-seccomp", 0)
    try:
        os.write(fd, data)
    except OSError:
        os.close(fd)
        return None
    os.lseek(fd, 0, os.SEEK_SET)
    return fd


# --- Cache directories the scanners genuinely need --------------------------
def trivy_cache_dir() -> Path:
    """Where Trivy keeps its vulnerability DB (env override respected)."""
    return Path(os.environ.get("TRIVY_CACHE_DIR") or
                Path.home() / ".cache" / "trivy")


def trivy_db_present() -> bool:
    """True when a cached Trivy DB exists and is non-empty.

    The sandboxed Trivy run uses --skip-db-update and reads this DB
    read-only; without it Trivy cannot run offline and must be marked
    unavailable (fail closed) rather than opening the network.
    Provision on the host with: trivy fs --download-db-only <dir>
    """
    db = trivy_cache_dir() / "db" / "trivy.db"
    try:
        return db.is_file() and db.stat().st_size > 0
    except OSError:
        return False


def semgrep_python_prefix() -> Path | None:
    """Install prefix of the Python environment that owns `semgrep`.

    Semgrep is pip-installed into the environment running this CLI, so
    its console script sits in <prefix>/bin/semgrep next to that
    environment's interpreter. Returns <prefix> when the script exists
    and is executable, else None. resolve_tool() in scanners.py uses
    the same candidate (``Path(sys.executable).parent / "semgrep"``);
    this module must not import scanners.py (scanners.py imports this
    module), so the one candidate that can hold a pip-installed tool
    is recomputed here. The sandbox needs the prefix — not just the
    script — because the script's shebang invokes the prefix's
    interpreter, which loads its stdlib and site-packages from
    <prefix>/lib.
    """
    try:
        exe = Path(sys.executable).resolve().parent / "semgrep"
        exe = exe.resolve()
    except (OSError, RuntimeError):
        return None
    if not (exe.is_file() and os.access(exe, os.X_OK)):
        return None
    # <prefix>/bin/semgrep -> <prefix>. A non-<prefix>/bin layout is
    # unusual; bind the script's own directory instead of guessing a
    # wider prefix (the interpreter would still be missing, but a
    # guessed wide bind is worse than a partial one).
    if exe.parent.name == "bin":
        return exe.parents[1]
    return exe.parent


def osv_cache_root() -> Path:
    """Cache root for OSV offline DBs (env override respected)."""
    override = os.environ.get("OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY")
    if override:
        return Path(override)
    return Path(os.environ.get("XDG_CACHE_HOME") or
                Path.home() / ".cache")


def osv_offline_db_present() -> bool:
    """True when an OSV offline DB zip exists for at least one ecosystem.

    Layout (upstream): <cache-root>/osv-scalibr/<ecosystem>/all.zip
    (this osv-scanner version) or <cache-root>/osv-scanner/<ecosystem>/
    all.zip (older). An empty cache dir does not count.
    """
    root = osv_cache_root()
    for sub in ("osv-scalibr", "osv-scanner"):
        try:
            d = root / sub
            if not d.is_dir():
                continue
            for eco in d.iterdir():
                if eco.is_dir() and (eco / "all.zip").is_file():
                    return True
        except OSError:
            continue
    return False


# --- Probe ------------------------------------------------------------------
@dataclass
class SandboxStatus:
    """Result of probing the sandbox on this machine."""
    available: bool
    bwrap: str | None = None
    seccomp_available: bool = False
    reason: str = ""
    detail: str = ""
    checks: dict = field(default_factory=dict)


_PROBE_CACHE: SandboxStatus | None = None
_PROBE_LOCK = threading.Lock()

# Probe script run INSIDE the sandbox (sh). Each check exits with a
# distinct code so the host knows exactly what failed. $ROOT is the
# probe project (read-only), $SCRATCH is the writable scratch dir,
# $SENTINEL is a host file outside the project that must be invisible.
_PROBE_SCRIPT = r"""
[ "$(id -u)" = 65534 ] || exit 10
[ "$(id -g)" = 65534 ] || exit 11
[ ! -e "$SENTINEL" ] || exit 12
[ ! -e /etc/shadow ] || exit 13
[ ! -e /root ] || { [ -z "$(ls -A /root 2>/dev/null)" ] || exit 14; }
echo probe-ok > "$SCRATCH/probe.txt" || exit 15
echo x > "$ROOT/probe-write" 2>/dev/null && exit 16
python3 -c "import socket; s=socket.socket(); s.settimeout(2); s.connect(('127.0.0.1', 9))" 2>/dev/null && exit 17
exit 0
"""
_PROBE_CHECK_NAMES = {
    10: "uid is 65534 (nobody)",
    11: "gid is 65534 (nogroup)",
    12: "host sentinel file is invisible",
    13: "/etc/shadow is invisible",
    14: "/root is empty/invisible",
    15: "scratch dir is writable",
    16: "project is read-only",
    17: "loopback connect is refused",
}

# Seccomp verification script: ptrace must fail with EPERM when the
# filter is loaded (without the filter, PTRACE_TRACEME on self succeeds).
_SECCOMP_PROBE_SCRIPT = (
    "python3 -c \"import ctypes; libc = ctypes.CDLL('libc.so.6', "
    "use_errno=True); rc = libc.ptrace(0, 0, 0, 0); "
    "raise SystemExit(0 if (rc == -1 and ctypes.get_errno() == 1) else 1)\""
)


def _run_probe_bwrap(argv: list[str], fds: list[int] | None = None,
                     timeout: float = 30.0) -> tuple[int, str, str]:
    """Run one bwrap probe invocation; (returncode, stdout, stderr).

    `fds` (e.g. the seccomp filter fd) must be inherited by the child
    via pass_fds — a bare subprocess.run would hand bwrap a closed fd.
    """
    try:
        proc = subprocess.run(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=timeout, start_new_session=True,
            pass_fds=tuple(fds or ()))
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "probe timed out"
    except OSError as e:
        return -2, "", f"probe could not start: {e}"


def _probe_once() -> SandboxStatus:
    """Run the real sandbox probe. Never raises."""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return SandboxStatus(
            available=False, reason="bwrap not found",
            detail="bubblewrap (bwrap) is not installed; scanners cannot "
                   "be isolated on this machine.")
    tmp = Path(tempfile.mkdtemp(prefix="vulnora-sandbox-probe-"))
    try:
        root = tmp / "project"
        root.mkdir()
        (root / "hello.txt").write_text("hello\n")
        scratch = tmp / "scratch"
        scratch.mkdir()
        sentinel = tmp / "sentinel.txt"
        sentinel.write_text("host-secret\n")
        sb = Sandbox(root)
        # Core probe: namespaces, mounts, uid, read-only project,
        # hidden host files, no network. No seccomp yet.
        argv, fds = sb._bwrap_argv(
            ["sh", "-c", _PROBE_SCRIPT],
            writable_dirs=[scratch],
            extra_env={"SENTINEL": str(sentinel), "ROOT": str(root),
                       "SCRATCH": str(scratch)},
            use_seccomp=False)
        rc, _out, err = _run_probe_bwrap(argv, fds)
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
        checks: dict[str, bool] = {}
        if rc != 0:
            name = _PROBE_CHECK_NAMES.get(rc, f"bwrap failed (rc={rc})")
            detail = (f"sandbox probe failed: {name}"
                      + (f"; bwrap stderr: {err.strip()[:300]}" if err.strip() else ""))
            return SandboxStatus(available=False, bwrap=bwrap,
                                 reason=f"probe failed: {name}",
                                 detail=detail, checks=checks)
        checks = {name: True for name in _PROBE_CHECK_NAMES.values()}
        probe_file = scratch / "probe.txt"
        if not (probe_file.is_file() and
                probe_file.read_text(errors="ignore").strip() == "probe-ok"):
            return SandboxStatus(
                available=False, bwrap=bwrap,
                reason="probe failed: scratch write not visible on host",
                detail="the sandboxed process wrote probe.txt but the host "
                       "could not read it back.",
                checks=checks)
        if (root / "probe-write").exists():
            return SandboxStatus(
                available=False, bwrap=bwrap,
                reason="probe failed: project was writable",
                detail="the sandboxed process wrote into the read-only "
                       "project.",
                checks=checks)
        # Seccomp probe: the filter must load AND actually deny ptrace.
        # Seccomp is defense-in-depth, so a failure here degrades the
        # sandbox (recorded) instead of failing it outright.
        seccomp_ok = False
        seccomp_reason = ""
        if _seccomp_bytes() is None:
            seccomp_reason = "libseccomp unavailable (no filter built)"
        else:
            argv2, fds2 = sb._bwrap_argv(
                ["sh", "-c", _SECCOMP_PROBE_SCRIPT],
                writable_dirs=[scratch], use_seccomp=True)
            rc2, _o2, err2 = _run_probe_bwrap(argv2, fds2)
            for fd in fds2:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if rc2 == 0:
                seccomp_ok = True
            else:
                seccomp_reason = ("seccomp filter did not enforce "
                                  f"(rc={rc2}; {err2.strip()[:200]})")
        return SandboxStatus(
            available=True, bwrap=bwrap, seccomp_available=seccomp_ok,
            reason="" if seccomp_ok else seccomp_reason,
            detail=("sandbox probe passed" +
                    ("" if seccomp_ok else f"; seccomp degraded: {seccomp_reason}")),
            checks=checks)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def probe_sandbox(force: bool = False) -> SandboxStatus:
    """Probe the sandbox on this machine (result cached per process).

    The probe runs the REAL bwrap with the REAL mount/namespace/env
    configuration used for scans — it is not a config inspection.
    Pass force=True to re-probe (e.g. after installing bwrap).
    """
    global _PROBE_CACHE
    if _PROBE_CACHE is not None and not force:
        return _PROBE_CACHE
    with _PROBE_LOCK:
        if _PROBE_CACHE is not None and not force:
            return _PROBE_CACHE
        status = _probe_once()
        _PROBE_CACHE = status
        return status


def reset_probe_cache() -> None:
    """Clear the cached probe result (tests only)."""
    global _PROBE_CACHE
    with _PROBE_LOCK:
        _PROBE_CACHE = None


# --- The sandbox -------------------------------------------------------------
class SandboxUnavailable(Exception):
    """Raised when a scan is attempted but the sandbox cannot be used."""


class Sandbox:
    """A bubblewrap sandbox configuration for one project root.

    Build with :meth:`for_root`; check :attr:`available` (which runs
    the probe) before use; wrap scanner commands with
    :meth:`wrap_command`.
    """

    def __init__(self, root: Path):
        try:
            resolved = Path(root).resolve()
        except (OSError, RuntimeError):
            resolved = Path(root)
        self.root = resolved
        self.repo_root = Path(__file__).resolve().parents[2]
        self._status: SandboxStatus | None = None
        # Invalid roots fail closed (available == False) rather than
        # raising: a caller that cannot build a sandbox must never fall
        # back to running the scanner unsandboxed.
        self._init_error = ""
        if resolved == Path("/"):
            self._init_error = "refusing to sandbox the filesystem root"
        elif not resolved.is_dir():
            self._init_error = f"not a directory: {resolved}"
        else:
            # Phase 9 H2: a root that contains (or lies within) a denied
            # directory is refused outright — the sandbox binds the
            # whole tree read-only, so an ancestor of ~/.ssh would bind
            # the keys along with the project.
            reason = denied_root_reason(resolved)
            if reason is not None:
                self._init_error = f"refusing to sandbox: {reason}"

    @classmethod
    def for_root(cls, root: Path) -> "Sandbox":
        return cls(root)

    @property
    def status(self) -> SandboxStatus:
        if self._init_error:
            return SandboxStatus(available=False, reason=self._init_error,
                                 detail=self._init_error)
        if self._status is None:
            self._status = probe_sandbox()
        return self._status

    @property
    def available(self) -> bool:
        return self.status.available

    @property
    def reason(self) -> str:
        return self.status.reason

    @property
    def seccomp_available(self) -> bool:
        return self.status.seccomp_available

    # -- command construction -------------------------------------------------
    def _bwrap_argv(self, cmd: list[str],
                    writable_dirs: list[Path] | None = None,
                    extra_env: dict[str, str] | None = None,
                    use_seccomp: bool | None = None,
                    ) -> tuple[list[str], list[int]]:
        """Build the bwrap argv for `cmd`. Returns (argv, fds-to-close).

        The caller must close the returned fds after spawning the child
        (they are passed to the child via pass_fds). Mount order matters:
        tmpfs hides come first, then read-only binds, then the project
        bind, then the writable binds (which must shadow the read-only
        project bind when the report dir lives inside the project).
        """
        bwrap = shutil.which("bwrap")
        if not bwrap:
            raise SandboxUnavailable("bwrap not found")
        use_seccomp = self.status.seccomp_available \
            if use_seccomp is None else use_seccomp
        argv: list[str] = [bwrap]
        # Namespaces. The net namespace is ALWAYS paired with the user
        # namespace: --unshare-net alone fails on this VM. cgroup is
        # best-effort (-try): resource limits come from prlimit, not
        # from cgroups, so a cgroup failure must not fail the scan.
        argv += ["--unshare-user", "--uid", str(SANDBOX_UID),
                 "--gid", str(SANDBOX_GID),
                 "--unshare-pid", "--unshare-ipc", "--unshare-uts",
                 "--unshare-net", "--unshare-cgroup-try",
                 "--hostname", SANDBOX_HOSTNAME]
        # Kill the sandboxed tree if bwrap (or its parent) dies, and
        # drop every capability (the user namespace already strips
        # them; this is defense-in-depth). --new-session is kept
        # deliberately: scanners.py kills the scanner's process group
        # on timeout, and _kill_process_group also kills bwrap's
        # direct children's groups (see scanners.py).
        argv += ["--die-with-parent", "--new-session", "--cap-drop", "ALL"]
        # Minimal /dev (null/zero/urandom/tty/...). /dev/shm is capped:
        # an uncapped shm is a resource-exhaustion vector.
        argv += ["--dev", "/dev", "--size", str(SHM_SIZE_BYTES),
                 "--tmpfs", "/dev/shm"]
        # Hide the host procfs (a fresh proc cannot be mounted in this
        # user namespace: --proc fails with EPERM on this VM) and the
        # host filesystem outside the explicit binds below.
        argv += ["--tmpfs", "/proc"]
        for d in HIDDEN_DIRS:
            argv += ["--tmpfs", d]
        # /etc is a tmpfs carrying ONLY the whitelisted non-secret
        # files (see ETC_WHITELIST for why the whole of /etc is not
        # bound). --ro-bind-try: a missing file is skipped, never fatal.
        argv += ["--tmpfs", "/etc"]
        for f in ETC_WHITELIST:
            argv += ["--ro-bind-try", f, f]
        # System libraries/binaries the scanners need to execute.
        for d in SYSTEM_RO_BINDS:
            argv += ["--ro-bind", d, d]
        # Vulnora's own tooling (scanner binaries, semgrep venv, rules).
        # Bound at their host paths so the scanner argv (absolute
        # paths) works unchanged inside the sandbox.
        for d in (self.repo_root / "tools",
                  self.repo_root / ".venv",
                  self.repo_root / "rules"):
            argv += ["--ro-bind-try", str(d), str(d)]
        # Semgrep's Python environment (PR #10, second CI failure):
        # on a developer machine that environment is the repo .venv
        # (bound above), but on a GitHub runner it is the hostedtoolcache
        # Python under /opt — which HIDDEN_DIRS hides. The runner's
        # semgrep then failed inside the sandbox with "No such file or
        # directory" for /opt/hostedtoolcache/.../bin/semgrep. Bind
        # that environment's install prefix read-only so the script,
        # its interpreter, stdlib and site-packages are all visible.
        # --ro-bind-try: a missing path is skipped, never fatal; a
        # prefix already bound above (repo .venv, /usr) is simply
        # bound twice. A Python install holds code, never credentials,
        # so a read-only bind does not weaken isolation.
        prefix = semgrep_python_prefix()
        if prefix is not None:
            argv += ["--ro-bind-try", str(prefix), str(prefix)]
        # Scanner caches the scanners genuinely need, read-only and
        # only when present on the host.
        if trivy_db_present():
            argv += ["--ro-bind-try", str(trivy_cache_dir()),
                     str(trivy_cache_dir())]
        if osv_offline_db_present():
            root = osv_cache_root()
            for sub in ("osv-scalibr", "osv-scanner"):
                argv += ["--ro-bind-try", str(root / sub), str(root / sub)]
        # The project, read-only, at its own path (so scanner-reported
        # paths match the host paths the parsers expect).
        argv += ["--ro-bind", str(self.root), str(self.root)]
        # Writable report dirs (must come AFTER the project bind so a
        # report dir inside the project shadows the read-only mount).
        for d in (writable_dirs or []):
            argv += ["--bind", str(d), str(d)]
        # Size-capped scratch tmpfs (HOME/TMPDIR point here).
        argv += ["--size", str(SCRATCH_SIZE_BYTES), "--tmpfs", SCRATCH_DIR]
        # Environment: clear everything, then set only the allow-list.
        argv += ["--clearenv"]
        env = dict(SANDBOX_ENV)
        if trivy_db_present():
            env["TRIVY_CACHE_DIR"] = str(trivy_cache_dir())
        if osv_offline_db_present():
            env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(osv_cache_root())
        if extra_env:
            env.update(extra_env)
        for k, v in env.items():
            argv += ["--setenv", k, v]
        # Seccomp (defense-in-depth; the sandbox runs without it when
        # the filter cannot be built, and the probe records that).
        fds: list[int] = []
        if use_seccomp:
            fd = _seccomp_fd()
            if fd is not None:
                argv += ["--seccomp", str(fd)]
                fds.append(fd)
        argv += ["--"]
        argv += _sandbox_limit_prefix()
        argv += list(cmd)
        return argv, fds

    def wrap_command(self, cmd: list[str],
                     writable_dirs: list[Path] | None = None,
                     extra_env: dict[str, str] | None = None,
                     ) -> tuple[list[str], list[int]]:
        """Return (argv, fds) to run `cmd` inside this sandbox.

        Raises SandboxUnavailable when the probe has failed: callers
        must fail closed instead of running the command unsandboxed.
        The caller owns the returned fds and must close them after
        spawning the child.
        """
        if not self.available:
            raise SandboxUnavailable(
                f"scanner sandbox unavailable: {self.reason or 'probe failed'}")
        return self._bwrap_argv(cmd, writable_dirs=writable_dirs,
                                extra_env=extra_env)

    def run(self, cmd: list[str], timeout: float | None = None,
            writable_dirs: list[Path] | None = None,
            extra_env: dict[str, str] | None = None,
            ) -> tuple[int, str, str]:
        """Run one command inside the sandbox; (rc, stdout, stderr).

        Convenience wrapper for the probe and the tests. Scanner runs
        in production go through scanners._run (process-group kill,
        output caps, deadline handling), not through here.
        """
        argv, fds = self.wrap_command(cmd, writable_dirs=writable_dirs,
                                      extra_env=extra_env)
        try:
            proc = subprocess.run(
                argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, timeout=timeout, start_new_session=True,
                env={"PATH": "/usr/bin:/bin"}, pass_fds=tuple(fds))
            return proc.returncode, proc.stdout, proc.stderr
        except subprocess.TimeoutExpired:
            return -1, "", "timeout"
        finally:
            for fd in fds:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _sandbox_limit_prefix() -> list[str]:
    """prlimit argv applied INSIDE the sandbox, before the scanner.

    CPU / file-size / fd-count match the Phase 2 legacy limits in
    scanners._limit_prefix; address space and process count are added
    here (the sandboxed uid is isolated, so nproc counts only sandbox
    processes — the same limit on the legacy path would count the
    operator's own processes and could break unrelated scans).
    """
    prlimit = shutil.which("prlimit")
    if not prlimit:
        return []
    return [prlimit,
            f"--cpu={LIMIT_CPU}",
            f"--fsize={LIMIT_FSIZE}",
            f"--nofile={LIMIT_NOFILE}",
            f"--as={LIMIT_AS}",
            f"--nproc={LIMIT_NPROC}",
            "--"]


def sandbox_summary(status: SandboxStatus | None = None) -> str:
    """One-line human-readable sandbox status for CLI output."""
    status = status or probe_sandbox()
    if unsafe_mode_enabled():
        return UNSAFE_WARNING
    if status.available:
        seccomp = "seccomp on" if status.seccomp_available \
            else "seccomp unavailable (namespaces/mounts still enforced)"
        return (f"Scanner isolation: bubblewrap sandbox active "
                f"(uid {SANDBOX_UID}, no network, read-only project, "
                f"{seccomp}).")
    return (f"WARNING: Scanner isolation is NOT available on this machine "
            f"({status.reason}). Scanners will be marked unavailable and "
            f"the assessment partial — never silently unsandboxed. Do not "
            f"scan arbitrary untrusted repositories.")
