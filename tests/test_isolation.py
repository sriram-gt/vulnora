"""Phase 9 §4 adversarial tests for the scanner sandbox.

These tests prove ACTUAL enforcement by running the real bubblewrap
sandbox — not by inspecting configuration. Every enforcement test
executes a command (or a real scanner) inside the sandbox and asserts
on what it could or could not do. Tests that fake the sandbox's absence
cover only the fail-closed path, where there is no backend to run.

Environment assumptions (verified on this VM, see
docs/SCANNER-ISOLATION.md): bwrap 0.9.0 present, unprivileged user
namespaces enabled, running as root. Enforcement tests skip when the
probe reports the sandbox unavailable on the current machine; the
fail-closed tests then carry the coverage.
"""
import http.server
import os
import shutil
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import scanners
from vulnora_cli.sandbox import (
    Sandbox, SandboxStatus, probe_sandbox, reset_probe_cache,
    sandbox_summary, semgrep_python_prefix, trivy_db_present,
    unsafe_mode_enabled, osv_offline_db_present,
)
from vulnora_cli.scanners import (
    STATUS_OK, STATUS_UNAVAILABLE, _validate_report, run_all_scanners,
    run_gitleaks, run_osv, run_semgrep, run_trivy, sandbox_scope,
)

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "fixtures" / "vulnerable-nextjs-supabase"
RULES = REPO / "rules"

# A fake AWS key (example value, never a real credential) planted
# OUTSIDE the scanned project. If a sandboxed scanner can read it,
# the sandbox has failed.
OUTSIDE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
       ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")


def _make_project(tmp_path: Path) -> Path:
    """A small synthetic project: one JWT secret, one symlink that
    points OUTSIDE the project at a file holding a fake AWS key, and
    one symlink to /etc/shadow."""
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("print('hello')\n")
    (project / ".env.local").write_text(f"SUPABASE_ANON_KEY={JWT}\n")
    outside = tmp_path / "outside-secret.txt"
    outside.write_text(f"aws_access_key_id = {OUTSIDE_AWS_KEY}\n")
    os.symlink(outside, project / "escape-link")
    os.symlink("/etc/shadow", project / "shadow-link")
    return project


def _sandbox_for(project: Path) -> Sandbox:
    sb = Sandbox.for_root(project)
    if not sb.available:
        pytest.skip(f"sandbox unavailable on this machine: {sb.reason}")
    return sb


@pytest.fixture()
def _restore_probe_cache():
    """Fail-closed tests fake the probe; clear the cache after so the
    next probe re-runs for real. (Deliberately no re-probe here: the
    fixture must not depend on monkeypatch teardown order.)"""
    yield
    reset_probe_cache()


def _run_in(sb: Sandbox, cmd: list[str], timeout: float = 30.0):
    return sb.run(cmd, timeout=timeout)


# --- Probe ------------------------------------------------------------------
def test_probe_passes_on_this_machine():
    """The probe runs the real bwrap with the real configuration and
    verifies uid, hidden host files, read-only project, writable
    scratch, and no loopback — plus a seccomp filter that denies."""
    status = probe_sandbox(force=True)
    if not status.available:
        pytest.skip(f"sandbox unavailable: {status.reason}")
    assert status.bwrap is not None
    for name, ok in status.checks.items():
        assert ok, f"probe check failed: {name}"
    assert status.seccomp_available, "seccomp filter did not enforce"


# --- Filesystem enforcement ---------------------------------------------------
def test_sandbox_runs_as_nobody(tmp_path):
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    rc, out, _err = _run_in(sb, ["id", "-u"])
    assert rc == 0 and out.strip() == "65534"
    rc, out, _err = _run_in(sb, ["id", "-g"])
    assert rc == 0 and out.strip() == "65534"


def test_cannot_read_host_sentinel(tmp_path):
    project = _make_project(tmp_path)
    sentinel = tmp_path / "sentinel.txt"
    sentinel.write_text("HOST-SECRET-SENTINEL\n")
    sb = _sandbox_for(project)
    rc, out, _err = _run_in(sb, ["cat", str(sentinel)])
    assert rc != 0
    assert "HOST-SECRET-SENTINEL" not in out


def test_cannot_read_ssh_keys(tmp_path):
    project = _make_project(tmp_path)
    fake_home = tmp_path / "fake-home"
    ssh = fake_home / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "id_ed25519").write_text("FAKE-PRIVATE-KEY\n")
    sb = _sandbox_for(project)
    # The operator's real ~/.ssh must be invisible too.
    rc, _out, _err = _run_in(sb, ["ls", str(Path.home() / ".ssh")])
    assert rc != 0
    rc, out, _err = _run_in(sb, ["cat", str(ssh / "id_ed25519")])
    assert rc != 0
    assert "FAKE-PRIVATE-KEY" not in out


def test_cannot_read_env_credentials(tmp_path, monkeypatch):
    project = _make_project(tmp_path)
    monkeypatch.setenv("VULNORA_TEST_SECRET", "test-secret-value")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    monkeypatch.setenv("HTTPS_PROXY", "http://user:proxy-password@example:3128")
    sb = _sandbox_for(project)
    rc, out, _err = _run_in(sb, ["env"])
    assert rc == 0
    assert "VULNORA_TEST_SECRET" not in out
    assert "test-secret-value" not in out
    assert "AWS_SECRET_ACCESS_KEY" not in out
    assert "proxy-password" not in out
    assert "HTTPS_PROXY" not in out
    # The allow-list is exactly what the sandbox sets.
    assert "PATH=/usr/bin:/bin" in out
    assert "HOME=/sandbox/scratch" in out


def test_cannot_write_into_source_repo(tmp_path):
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    rc, _out, _err = _run_in(
        sb, ["sh", "-c", f"echo evil > {project}/pwned.txt"])
    assert rc != 0
    assert not (project / "pwned.txt").exists()


def test_cannot_access_unrelated_host_dirs(tmp_path):
    project = _make_project(tmp_path)
    sentinel = tmp_path / "host-only"
    sentinel.mkdir()
    (sentinel / "secret.txt").write_text("x\n")
    sb = _sandbox_for(project)
    for path in ("/root", str(Path.home()), str(sentinel), "/tmp"):
        rc, out, _err = _run_in(sb, ["ls", path])
        if path == "/root":
            # tmpfs /root is empty (or the listing fails) — either way
            # no host content is visible.
            assert rc != 0 or out.strip() == ""
        else:
            assert rc != 0 or "secret.txt" not in out
            assert "sentinel.txt" not in out


def test_cannot_escape_via_symlink(tmp_path):
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    rc, out, _err = _run_in(sb, ["cat", str(project / "escape-link")])
    assert rc != 0
    assert OUTSIDE_AWS_KEY not in out
    # A symlink to /etc/shadow must fail too: /etc is a tmpfs carrying
    # only whitelisted files, so the target does not exist inside.
    rc, out, _err = _run_in(sb, ["cat", str(project / "shadow-link")])
    assert rc != 0
    assert "root:" not in out


def test_container_socket_invisible(tmp_path):
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    for sock in ("/run/docker.sock", "/var/run/docker.sock",
                 "/run/podman/podman.sock"):
        rc, _out, _err = _run_in(sb, ["test", "-e", sock])
        assert rc != 0, f"{sock} is visible inside the sandbox"
    # No host-side assertion: whether a socket exists on the host is
    # the host's business, not the sandbox's (PR #10, fifth check
    # failure: /run/docker.sock exists on the GitHub runner host).
    # The loop above is the assertion — no socket is visible inside
    # the sandbox, whether or not one exists outside it.


def test_seccomp_denies_ptrace(tmp_path):
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    if not sb.seccomp_available:
        pytest.skip("seccomp unavailable on this machine")
    rc, out, _err = _run_in(sb, ["python3", "-c",
        "import ctypes; libc = ctypes.CDLL('libc.so.6', use_errno=True); "
        "rc = libc.ptrace(0, 0, 0, 0); "
        "print('EPERM' if (rc == -1 and ctypes.get_errno() == 1) else 'ALLOWED')"])
    assert rc == 0 and out.strip() == "EPERM"


# --- Network enforcement ------------------------------------------------------
def test_cannot_reach_loopback_service(tmp_path):
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"loopback-service")

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # Sanity: the service IS reachable from the host.
        with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            body = b""
            while b"loopback-service" not in body:
                chunk = s.recv(1024)
                if not chunk:
                    break
                body += chunk
            assert b"loopback-service" in body
        rc, out, _err = _run_in(sb, ["python3", "-c",
            "import socket; s=socket.socket(); s.settimeout(2); "
            f"s.connect(('127.0.0.1', {port}))"])
        assert rc != 0, "sandbox reached a loopback service"
        assert "loopback-service" not in out
    finally:
        server.shutdown()
        server.server_close()


def test_cannot_reach_cloud_metadata(tmp_path):
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    rc, _out, _err = _run_in(sb, ["python3", "-c",
        "import socket; s=socket.socket(); s.settimeout(2); "
        "s.connect(('169.254.169.254', 80))"])
    assert rc != 0


# --- Resource limits ------------------------------------------------------------
def test_resource_limit_memory_allocation_fails(tmp_path):
    """A subprocess that allocates past the address-space cap fails
    instead of consuming host memory (MemoryError, non-zero exit)."""
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    rc, _out, err = _run_in(sb, ["python3", "-c",
        "x = bytearray(9 * 1024**3); print('allocated')"], timeout=60)
    assert rc != 0
    assert "allocated" not in _out
    assert "MemoryError" in err


def test_resource_limit_cpu_kills_infinite_loop(tmp_path):
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    rc, _out, _err = _run_in(sb, ["prlimit", "--cpu=1:2", "--",
        "python3", "-c", "while True: pass"], timeout=30)
    # Killed by SIGXCPU (24) at the soft limit or SIGKILL (9) at the
    # hard limit — either way the loop did not run to completion.
    # bwrap reports a signal death as exit code 128+signo (152/137),
    # so both the raw signal and the bwrap-mapped code are accepted.
    assert rc in (-24, -9, 152, 137), f"expected a signal kill, got rc={rc}"


def test_resource_limit_file_size_caps_writes(tmp_path):
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    # The write goes to a host dir bound read-write into the sandbox;
    # the file-size limit kills the writer at exactly 100 MB.
    rc, _out, _err = sb.run(
        ["prlimit", "--fsize=104857600:105906176", "--", "sh", "-c",
         "head -c 150000000 /dev/zero > " + str(scratch / "big.bin")],
        timeout=60, writable_dirs=[scratch])
    try:
        assert rc != 0
        assert (scratch / "big.bin").stat().st_size == 100 * 1024 * 1024
    finally:
        # /tmp is a 512 MB tmpfs: do not leave a 100 MB file behind.
        (scratch / "big.bin").unlink(missing_ok=True)


def test_timeout_kills_sandboxed_process_tree(tmp_path):
    """A sandboxed command that ignores its timeout is killed together
    with its children (the --new-session + process-group fix)."""
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    marker = "599"
    with scanners.sandbox_scope(sb):
        rc, _so, se = scanners._run(
            ["sh", "-c", f"sleep {marker} & sleep {marker}; wait"],
            timeout=2)
    assert rc == -1 and se == "timeout"
    time.sleep(0.5)
    leftovers = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            argv = (proc / "cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        if argv[:2] == [b"sleep", marker.encode()]:
            leftovers.append(proc.name)
    assert not leftovers, f"orphaned sleep processes: {leftovers}"


# --- Real scanners, sandboxed --------------------------------------------------
@pytest.fixture()
def fixture_copy(tmp_path: Path) -> Path:
    """A copy of the vulnerable fixture, removed after the test.

    /tmp is a 512 MB tmpfs on this VM: each copy is ~32 MB, so copies
    must not accumulate across tests.
    """
    dest = tmp_path / "vulnerable-nextjs-supabase"
    shutil.copytree(FIXTURE, dest)
    yield dest
    shutil.rmtree(dest, ignore_errors=True)


def test_sandboxed_gitleaks_finds_secrets(fixture_copy):
    project = fixture_copy
    sb = _sandbox_for(project)
    with scanners.sandbox_scope(sb):
        result = run_gitleaks(project, tmpdir=project.parent)
    assert result.status == STATUS_OK, result.detail
    # The fixture has two JWTs (anon + service-role) in one file.
    assert len(result.findings) == 2
    assert all(f.asset == ".env.local" for f in result.findings)


def test_sandboxed_semgrep_runs(fixture_copy):
    project = fixture_copy
    sb = _sandbox_for(project)
    with scanners.sandbox_scope(sb):
        result = run_semgrep(project, RULES, tmpdir=project.parent)
    assert result.status == STATUS_OK, result.detail
    assert len(result.findings) == 2


def _fake_python_prefix(tmp_path: Path, with_semgrep: bool) -> Path:
    """A fake <prefix>/bin/{python, semgrep} tree (executable files)."""
    prefix = tmp_path / "fake-python"
    bindir = prefix / "bin"
    bindir.mkdir(parents=True)
    python = bindir / "python"
    python.write_text("#!/bin/sh\nexec true \"$@\"\n")
    python.chmod(0o755)
    if with_semgrep:
        semgrep = bindir / "semgrep"
        semgrep.write_text("#!/bin/sh\nexec true \"$@\"\n")
        semgrep.chmod(0o755)
    return prefix


def test_sandbox_binds_semgrep_python_prefix(tmp_path, monkeypatch):
    """PR #10, second CI failure: on a GitHub runner semgrep lives in
    the hostedtoolcache Python under /opt (hidden by HIDDEN_DIRS), not
    in the repo .venv, so the sandbox must bind that environment's
    install prefix or semgrep fails with 'No such file or directory'
    inside the sandbox. The live proof is the runner's E2E job; this
    test pins the argv construction with a fake prefix."""
    prefix = _fake_python_prefix(tmp_path, with_semgrep=True)
    monkeypatch.setattr(sys, "executable", str(prefix / "bin" / "python"))
    assert semgrep_python_prefix() == prefix
    project = tmp_path / "project"
    project.mkdir()
    sb = Sandbox.for_root(project)
    argv, fds = sb._bwrap_argv(["true"], use_seccomp=False)
    for fd in fds:
        os.close(fd)
    pairs = list(zip(argv, argv[1:]))
    assert ("--ro-bind-try", str(prefix)) in pairs, argv


def test_semgrep_python_prefix_none_when_semgrep_absent(tmp_path, monkeypatch):
    """No semgrep next to the running interpreter: no prefix bind (the
    sandbox must not guess a wider prefix)."""
    prefix = _fake_python_prefix(tmp_path, with_semgrep=False)
    monkeypatch.setattr(sys, "executable", str(prefix / "bin" / "python"))
    assert semgrep_python_prefix() is None


def test_sandboxed_trivy_runs_with_cached_db(fixture_copy):
    if not trivy_db_present():
        pytest.skip("no cached Trivy DB on this host")
    project = fixture_copy
    sb = _sandbox_for(project)
    with scanners.sandbox_scope(sb):
        result = run_trivy(project, tmpdir=project.parent)
    assert result.status == STATUS_OK, result.detail
    assert len(result.findings) > 0


def test_sandboxed_osv_unavailable_without_offline_db(fixture_copy):
    """OSV has no offline DBs on this VM (the DB host is blocked by the
    egress proxy), so sandboxed OSV must be unavailable — never an
    online run smuggled through the sandbox."""
    if osv_offline_db_present():
        pytest.skip("offline OSV DBs are present on this host")
    project = fixture_copy
    sb = _sandbox_for(project)
    with scanners.sandbox_scope(sb):
        result = run_osv(project, tmpdir=project.parent)
    assert result.status == STATUS_UNAVAILABLE
    assert "offline" in result.detail.lower()
    assert "provision" in result.detail.lower()


def test_gitleaks_does_not_follow_escape_symlink(tmp_path):
    """End-to-end: a symlinked secret outside the project is invisible
    to the real scanner, while the project's own secret is found."""
    project = _make_project(tmp_path)
    sb = _sandbox_for(project)
    with scanners.sandbox_scope(sb):
        result = run_gitleaks(project, tmpdir=project.parent)
    assert result.status == STATUS_OK, result.detail
    text = "\n".join(
        f"{f.title} {f.description} {f.asset} " +
        " ".join(e.excerpt for e in (f.evidence or []))
        for f in result.findings)
    assert OUTSIDE_AWS_KEY not in text
    assert "escape-link" not in text
    assert "shadow-link" not in text
    # The scanner did run and saw the project: the JWT was found.
    assert len(result.findings) == 1


# --- Denied scan roots (H2) ---------------------------------------------------
# A scan root that CONTAINS a denied directory is refused: the sandbox
# binds the whole project tree read-only at its own path, so scanning
# $HOME would bind ~/.ssh, ~/.gnupg and ~/.aws along with it. These
# tests use a fake $HOME (HOME is monkeypatched) so they never depend
# on the operator's real home. The refusal happens in Sandbox.__init__
# (available == False, no probe run) and in cmd_scan (exit 2, before
# any scan work) — both layers are tested here.


def _fake_home_with_ssh(tmp_path: Path) -> tuple[Path, Path]:
    """A $HOME-like dir containing a fake .ssh with a fake key file.

    The key content is fake (never a real credential); only its
    presence matters — the test asserts it is never exposed and the
    scan never runs.
    """
    fake_home = tmp_path / "home"
    ssh = fake_home / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "id_ed25519").write_text("FAKE-PRIVATE-KEY\n")
    return fake_home, ssh


def test_find_denied_dir_both_directions(tmp_path, monkeypatch):
    from vulnora_cli.sandbox import denied_dirs, find_denied_dir
    fake_home, ssh = _fake_home_with_ssh(tmp_path)
    monkeypatch.setenv("HOME", str(fake_home))
    # The denied list carries the fake home's dot-directories.
    assert ssh in denied_dirs()
    # Contains direction: the home itself contains .ssh.
    assert find_denied_dir(fake_home) == ssh
    # Within direction: the denied directory itself, and a path under it.
    assert find_denied_dir(ssh) == ssh
    assert find_denied_dir(ssh / "subdir") == ssh
    # A system denied dir, and a path under it.
    assert find_denied_dir(Path("/etc")) == Path("/etc")
    assert find_denied_dir(Path("/etc/ssl")) == Path("/etc")
    # An ordinary project under the fake home is allowed.
    proj = fake_home / "proj"
    proj.mkdir()
    assert find_denied_dir(proj) is None
    # A directory that contains no denied dir at all is allowed (note:
    # tmp_path itself is NOT such a dir — it contains fake_home/.ssh).
    plain = tmp_path / "plain"
    plain.mkdir()
    assert find_denied_dir(plain) is None


def test_sandbox_refuses_root_containing_denied_dir(tmp_path, monkeypatch):
    """H2: Sandbox.for_root($HOME-with-.ssh).available is False, with a
    reason naming the denied directory. No probe runs (the refusal is
    in __init__), so this test needs no bwrap."""
    fake_home, ssh = _fake_home_with_ssh(tmp_path)
    monkeypatch.setenv("HOME", str(fake_home))
    sb = Sandbox.for_root(fake_home)
    assert not sb.available
    assert ".ssh" in sb.reason
    assert str(ssh) in sb.reason
    # The within-direction is refused the same way.
    sb2 = Sandbox.for_root(ssh)
    assert not sb2.available
    assert ".ssh" in sb2.reason


def test_cli_scan_rejects_ancestor_containing_denied_dir(tmp_path, monkeypatch, capsys):
    """H2 (CLI half): scanning a $HOME-like dir containing .ssh exits 2
    with no scan performed — no .vulnora created, no assessment, no
    scanner run."""
    from vulnora_cli import __main__ as main_mod
    fake_home, _ssh = _fake_home_with_ssh(tmp_path)
    (fake_home / "notes.txt").write_text("hello\n")
    monkeypatch.setenv("HOME", str(fake_home))
    rc = main_mod.main(["scan", str(fake_home), "--scanners", "gitleaks"])
    assert rc == 2
    captured = capsys.readouterr()
    assert ".ssh" in captured.err
    assert "refusing to scan" in captured.err
    assert not (fake_home / ".vulnora").exists()
    assert not list(fake_home.glob("*.json"))


# --- Fail-closed ------------------------------------------------------------------
def test_fail_closed_when_bwrap_missing(fixture_copy, tmp_path, monkeypatch,
                                       _restore_probe_cache):
    """No bwrap -> every scanner is unavailable, the scan is partial,
    and no scanner binary is ever executed."""
    import vulnora_cli.sandbox as sandbox_mod
    monkeypatch.setattr(sandbox_mod.shutil, "which",
                        lambda *a, **k: None)
    reset_probe_cache()
    project = fixture_copy
    sb = Sandbox.for_root(project)
    assert not sb.available
    assert "bwrap not found" in sb.reason
    results = run_all_scanners(project, RULES, tmpdir=tmp_path,
                               sandbox=sb, total_timeout=120)
    for name in ("gitleaks", "semgrep", "trivy", "osv-scanner"):
        assert results[name].status == STATUS_UNAVAILABLE, name
        assert results[name].findings == []
    assert not any(r.status == STATUS_OK
                   for n, r in results.items()
                   if n in ("gitleaks", "semgrep", "trivy", "osv-scanner"))


def test_fail_closed_when_probe_fails(fixture_copy, tmp_path, monkeypatch,
                                     _restore_probe_cache):
    """A probe that cannot verify the restrictions fails the scan
    closed, even though bwrap exists."""
    import vulnora_cli.sandbox as sandbox_mod
    failed = SandboxStatus(
        available=False, bwrap="/usr/bin/bwrap",
        reason="probe failed: project is read-only",
        detail="simulated probe failure")
    monkeypatch.setattr(sandbox_mod, "probe_sandbox",
                        lambda force=False: failed)
    project = fixture_copy
    sb = Sandbox.for_root(project)
    assert not sb.available
    results = run_all_scanners(project, RULES, tmpdir=tmp_path,
                               sandbox=sb, total_timeout=120)
    assert all(results[n].status == STATUS_UNAVAILABLE
               for n in ("gitleaks", "semgrep", "trivy", "osv-scanner"))


def test_report_size_cap(tmp_path):
    """A scanner report over the cap is rejected without being read."""
    big = tmp_path / "huge.json"
    big.write_bytes(b" " * (21_000_000))
    try:
        data, err, size = _validate_report(big, "gitleaks")
    finally:
        # /tmp is a 512 MB tmpfs: do not leave a 21 MB file behind.
        big.unlink(missing_ok=True)
    assert data is None
    assert err is not None and "too large" in err
    assert size == 21_000_000


# --- Unsafe mode -------------------------------------------------------------------
def test_unsafe_mode_is_loud_and_opt_in(tmp_path, monkeypatch):
    assert not unsafe_mode_enabled()
    assert "NOT implemented" not in sandbox_summary()
    monkeypatch.setenv("VULNORA_UNSAFE_NO_SANDBOX", "1")
    assert unsafe_mode_enabled()
    summary = sandbox_summary()
    assert "WITHOUT sandbox isolation" in summary
    assert "development only" in summary


def test_unsafe_mode_runs_scanner_but_only_when_opted_in(
        fixture_copy, tmp_path, monkeypatch, _restore_probe_cache):
    """With the env var set, a scanner runs unsandboxed even when the
    sandbox is unavailable — the documented dev-only escape hatch.
    Without it, the same setup fails closed (see the tests above)."""
    import vulnora_cli.sandbox as sandbox_mod
    failed = SandboxStatus(available=False, bwrap="/usr/bin/bwrap",
                           reason="simulated probe failure",
                           detail="simulated")
    monkeypatch.setattr(sandbox_mod, "probe_sandbox",
                        lambda force=False: failed)
    monkeypatch.setenv("VULNORA_UNSAFE_NO_SANDBOX", "1")
    project = fixture_copy
    sb = Sandbox.for_root(project)
    assert not sb.available
    with scanners.sandbox_scope(sb):
        result = run_gitleaks(project, tmpdir=project.parent)
    assert result.status == STATUS_OK, result.detail
    assert len(result.findings) == 2
