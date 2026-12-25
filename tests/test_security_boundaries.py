"""Phase 10 §4 — Phase 9 security-boundary tests (workstream 2).

These tests verify the Phase 9 security boundaries END TO END, from
the caller's side, rather than re-testing the internals that
``tests/test_isolation.py``, ``tests/test_auth.py``,
``tests/test_scan_roots.py`` and ``tests/test_integrity.py`` already
cover. They extend, and do not duplicate, those files:

- §1 sandbox invocation: the REAL scanner command is proven to pass
  through the REAL ``bwrap`` binary (recorded ``wrap_command`` argv),
  not merely that a flag is set.
- §2 read-only project: a REAL sandboxed scan leaves the project
  byte-identical.
- §3 host credentials: ``/etc`` inside the sandbox holds ONLY the
  whitelist, and ``~/.aws`` / ``~/.gnupg`` / ``/etc/shadow`` are
  unreachable from within the sandbox context.
- §4 scan roots: CLI refusal of every denied directory, and the
  server-side ordering (auth precedes path validation).
- §5 API-scan auth: the auth matrix for ``POST /api/scans`` itself,
  including the session-cookie + CSRF rule for scans.
- §6 integrity gating: a tampered / substituted binary is never
  executed by ``run_all_scanners``, while the other scanners still run.
- §7 honest failure recording: a REAL failing scanner and a REAL
  partial CLI scan are recorded as partial, never as clean.
  FIXED 2026-12-02 (was a known Medium defect): Semgrep with a
  missing/invalid rules dir exited 7 and wrote a report whose
  `errors` array said no config was found and nothing was scanned —
  but run_semgrep recorded `ok` with 0 findings. The runner now
  inspects the report's `errors` array (see
  test_real_semgrep_with_missing_rules_is_invalid_output_not_ok);
  the fix belongs in the runner, not in this file.

LABELLING — every test is labelled REAL or MOCKED in its name and
docstring. REAL means the test executes the actual hardened path
(real bwrap, real scanner binary, real hash check, real HTTP layer
via ``TestClient``). MOCKED means the test simulates a condition the
environment cannot produce for real (a crashing runner — the
integrity gate refuses any substituted crashing binary before it can
run — see ``test_mocked_crashing_runner_recorded_failed``); mocked
tests are unit-level and never presented as isolation/security tests.

Environment assumptions (verified on this VM 2026-12-02): bwrap 0.9.0
present and the probe passes (uid 65534, seccomp enforcing); a cached
Trivy DB is present; OSV offline DBs are NOT provisioned (the DB host
returns 403), so every cold scan is partial with OSV unavailable
(exit 3). ``/tmp`` is a 512 MB tmpfs: fixture copies live in
``workdir`` (a private mkdtemp dir) and are removed after each test, and
``VULNORA_MIN_TMP_MB=10`` is set wherever the CLI pre-flight runs.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))

import auth as auth_mod
import db as db_mod
import app as server_app
import scan_jobs as scan_jobs_mod
from fastapi.testclient import TestClient

from vulnora_cli import scanners
from vulnora_cli.sandbox import Sandbox, probe_sandbox
from vulnora_cli.scanners import (
    STATUS_FAILED, STATUS_INVALID_OUTPUT, STATUS_OK, STATUS_UNAVAILABLE,
    run_all_scanners, run_gitleaks, run_semgrep, sandbox_scope,
)

REPO = Path(__file__).resolve().parents[1]
FIXTURE = REPO / "fixtures" / "vulnerable-nextjs-supabase"
RULES = REPO / "rules"
TOOLS = REPO / "tools"
TOKEN = "vulnora_test_token_0123456789abcdef0123456789abcdef"

# Fake credentials (example values, never real): planted OUTSIDE the
# scanned project to prove the sandbox cannot reach them.
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
FAKE_AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


# --- Shared fixtures ---------------------------------------------------------

@pytest.fixture()
def workdir() -> Path:
    """A private scratch dir for one test, removed after it.

    Deliberately NOT pytest's tmp_path: /tmp/pytest-of-root is wiped
    by concurrent workstreams on this shared VM (verified 2026-12-02:
    another workstream's `rm -rf /tmp/pytest-of-root` deleted fixture
    copies mid-scan), so this file uses its own mkdtemp prefix.
    /tmp is a 512 MB tmpfs: each fixture copy is ~66 MB, so copies
    must not accumulate across tests.
    """
    d = Path(tempfile.mkdtemp(prefix="vulnora-sb-"))
    yield d
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture()
def fixture_copy(workdir: Path) -> Path:
    """A copy of the vulnerable fixture, removed after the test."""
    dest = workdir / "vulnerable-nextjs-supabase"
    shutil.copytree(FIXTURE, dest)
    yield dest
    shutil.rmtree(dest, ignore_errors=True)


def _sandbox_for(project: Path) -> Sandbox:
    sb = Sandbox.for_root(project)
    if not sb.available:
        pytest.skip(f"sandbox unavailable on this machine: {sb.reason}")
    return sb


def _hash_tree(root: Path) -> dict[str, str]:
    """{relative path: sha256} for every regular file under root."""
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out[str(p.relative_to(root))] = hashlib.sha256(
                p.read_bytes()).hexdigest()
    return out


class _SpaciousUsage:
    total = 10 ** 12
    used = 10 ** 9
    free = 10 ** 12 - 10 ** 9


@pytest.fixture(autouse=True)
def _isolate_server(monkeypatch):
    """Server-side isolation, mirroring test_auth.py / test_scan_roots.py.

    Harmless for the CLI-only tests (they never touch the server);
    required for every TestClient test below. Uses a private mkdtemp
    dir, not tmp_path (see `workdir`: /tmp/pytest-of-root is wiped by
    concurrent workstreams on this VM).
    """
    srv_tmp = Path(tempfile.mkdtemp(prefix="vulnora-sb-srv-"))
    monkeypatch.setattr(db_mod, "DB_PATH", srv_tmp / "test.db")
    monkeypatch.setenv("VULNORA_API_TOKEN", TOKEN)
    monkeypatch.setenv("VULNORA_AUTH_FILE", str(srv_tmp / "auth.json"))
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(srv_tmp / "allowed"))
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setattr(shutil, "disk_usage", lambda p: _SpaciousUsage())
    auth_mod.reset_rate_limiters()
    auth_mod.revoke_all_sessions()
    scan_jobs_mod.JOBS.clear()
    (srv_tmp / "allowed").mkdir(exist_ok=True)
    yield
    auth_mod.reset_rate_limiters()
    auth_mod.revoke_all_sessions()
    # A background job thread may still hold the single-scan semaphore
    # when the test returns (the fake CLI is instant, but thread
    # scheduling is not). Drain it so the lock never leaks into the
    # next test.
    if scan_jobs_mod.SCAN_LOCK.acquire(timeout=10):
        scan_jobs_mod.SCAN_LOCK.release()
    scan_jobs_mod.JOBS.clear()
    shutil.rmtree(srv_tmp, ignore_errors=True)


@pytest.fixture()
def client():
    return TestClient(server_app.app, raise_server_exceptions=False)


@pytest.fixture()
def headers():
    return {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture()
def fake_cli(monkeypatch):
    """A fake _run_cli_streaming that records calls and does nothing.

    The endpoint returns 202 before the job runs, so a 202 here means
    'accepted for scanning'; a 400/401/403 means validation or auth
    rejected it before any job existed.
    """
    calls: list = []

    def _fake(target, line_cb, job_id=None):
        calls.append((str(target), job_id))
        return 0, "", "", False, False

    monkeypatch.setattr(server_app, "_run_cli_streaming", _fake)
    return calls


def _project(_unused: Path, name: str = "proj") -> Path:
    """A project inside the server's allowed roots (VULNORA_SCAN_ROOTS,
    set by _isolate_server to <srv_tmp>/allowed). The argument is kept
    for call-site symmetry; the roots dir comes from the environment."""
    import os as _os
    roots = _os.environ["VULNORA_SCAN_ROOTS"]
    p = Path(roots) / name
    p.mkdir(parents=True, exist_ok=True)
    return p


# --- §1 Scanners run through the configured isolation backend (REAL) -------

def test_real_run_all_scanners_invokes_bwrap(fixture_copy, workdir,
                                               monkeypatch):
    """REAL: the real Gitleaks command passes through the real bwrap
    binary when run via run_all_scanners with the default sandbox
    ("auto"). The recording wrapper delegates to the real
    Sandbox.wrap_command, so the scanner genuinely runs sandboxed;
    the test only observes the argv it was given."""
    project = fixture_copy
    calls: list[list[str]] = []
    orig_wrap = Sandbox.wrap_command

    def recording_wrap(self, cmd, writable_dirs=None, extra_env=None):
        argv, fds = orig_wrap(self, cmd, writable_dirs=writable_dirs,
                              extra_env=extra_env)
        calls.append(list(argv))
        return argv, fds

    import vulnora_cli.sandbox as sandbox_mod
    monkeypatch.setattr(sandbox_mod.Sandbox, "wrap_command", recording_wrap)
    results = run_all_scanners(project, RULES, wanted={"gitleaks"},
                               tmpdir=workdir, sandbox="auto",
                               total_timeout=300)
    assert results["gitleaks"].status == STATUS_OK, \
        results["gitleaks"].detail
    assert len(results["gitleaks"].findings) == 2
    assert calls, "no scanner command went through Sandbox.wrap_command"
    bwrap = shutil.which("bwrap")
    assert bwrap is not None
    for argv in calls:
        assert argv[0] == bwrap, f"scanner not run via bwrap: {argv[:3]}"
        assert "--unshare-net" in argv
        assert "--cap-drop" in argv and "ALL" in argv
        # The project is bound read-only at its own path (among
        # several --ro-bind entries for /usr, /lib, ...).
        pairs = [(argv[i + 1], argv[i + 2])
                 for i, a in enumerate(argv[:-2]) if a == "--ro-bind"]
        assert (str(project), str(project)) in pairs, \
            f"project not ro-bound in bwrap argv: {pairs}"
        # The scanner binary itself is the tail of the command.
        assert any("gitleaks" in a for a in argv)


def test_real_sandbox_argv_contains_enforcement_flags(workdir):
    """REAL (argv construction, no mocks): the argv the sandbox builds
    for a scanner carries every enforcement flag — namespaces, uid,
    cap-drop, hidden host dirs, /etc tmpfs, clearenv, seccomp when
    available. Live enforcement of these flags is proven by the probe
    and by the companion tests in test_isolation.py; this test pins
    the construction so a regression cannot silently drop a flag."""
    project = workdir / "project"
    project.mkdir()
    sb = _sandbox_for(project)
    argv, fds = sb._bwrap_argv(["id"])
    for fd in fds:
        os.close(fd)
    assert argv[0] == shutil.which("bwrap")
    for flag in ("--unshare-user", "--unshare-pid", "--unshare-ipc",
                 "--unshare-uts", "--unshare-net"):
        assert flag in argv, f"missing namespace flag {flag}"
    assert argv[argv.index("--uid") + 1] == "65534"
    assert argv[argv.index("--gid") + 1] == "65534"
    assert "--cap-drop" in argv and argv[argv.index("--cap-drop") + 1] == "ALL"
    assert "--die-with-parent" in argv
    assert "--clearenv" in argv
    # Host directories are hidden with tmpfs, not bound.
    for hidden in ("/home", "/root", "/tmp", "/sys", "/srv", "/mnt",
                   "/media", "/opt", "/run", "/proc"):
        assert "--tmpfs" in argv and hidden in argv, \
            f"{hidden} is not hidden with tmpfs"
    assert "--tmpfs" in argv and "/etc" in argv
    if sb.seccomp_available:
        assert "--seccomp" in argv


def test_real_sandbox_context_active_inside_runner(fixture_copy):
    """REAL: while a runner executes under the ambient sandbox,
    scanners._sandboxed() is True and the effective sandbox is the
    live one; outside a scan it is False. This is the flag the
    runners themselves consult before deciding whether _run may
    execute a scanner at all."""
    project = fixture_copy
    sb = _sandbox_for(project)
    assert not scanners._sandboxed()
    with sandbox_scope(sb):
        assert scanners._sandboxed()
        assert scanners._resolve_effective_sandbox() is sb
    assert not scanners._sandboxed()


# --- §2 Project mounts are read-only (REAL) ---------------------------------

def test_real_scan_leaves_project_byte_identical(fixture_copy, workdir):
    """REAL: a full sandboxed run of Gitleaks + Semgrep over the
    vulnerable fixture leaves every project file byte-identical and
    creates no new files (and no .vulnora) inside the project. A
    scanner-side write attempt would show up here as a changed hash
    or an added file — the read-only mount is proven by the scan's
    own side effects, or lack of them."""
    project = fixture_copy
    before = _hash_tree(project)
    results = run_all_scanners(project, RULES,
                               wanted={"gitleaks", "semgrep"},
                               tmpdir=workdir, sandbox="auto",
                               total_timeout=300)
    assert results["gitleaks"].status == STATUS_OK, \
        results["gitleaks"].detail
    assert results["semgrep"].status == STATUS_OK, \
        results["semgrep"].detail
    after = _hash_tree(project)
    assert after == before, (
        "project tree changed during a sandboxed scan: "
        f"added={sorted(set(after) - set(before))} "
        f"removed={sorted(set(before) - set(after))} "
        f"changed={sorted(k for k in before if before.get(k) != after.get(k))}")
    # (The fixture ships a pre-existing git-ignored .vulnora; it is
    # part of the hashed tree above, so any scanner write into it
    # would already fail the comparison.)


# --- §3 Host credentials are not exposed inside the sandbox (REAL) ----------

def test_real_etc_inside_sandbox_contains_only_whitelist(workdir):
    """REAL: `ls /etc` from inside the sandbox shows only the
    whitelisted non-secret files (passwd, group, hosts, resolv.conf,
    nsswitch.conf, localtime, ssl). shadow, gshadow, sudoers and ssh
    are absent — the whole-/etc bind that used to expose them (Phase 9
    H2 note in sandbox.py) is gone."""
    project = workdir / "project"
    project.mkdir()
    sb = _sandbox_for(project)
    rc, out, _err = sb.run(["ls", "/etc"], timeout=30)
    assert rc == 0
    entries = set(out.split())
    for forbidden in ("shadow", "gshadow", "sudoers", "sudoers.d",
                      "ssh", "passwd-", "group-"):
        assert forbidden not in entries, f"/etc/{forbidden} visible in sandbox"
    for expected in ("passwd", "group", "hosts", "resolv.conf"):
        assert expected in entries, f"/etc/{expected} missing in sandbox"


def test_real_aws_gnupg_and_shadow_invisible_inside_sandbox(workdir):
    """REAL: fake AWS credentials and a fake GnuPG key planted OUTSIDE
    the project, plus the operator's real ~/.ssh, ~/.aws, ~/.gnupg
    and /etc/shadow + /etc/gshadow, are all unreachable from inside
    the sandbox: every read fails and no credential content appears
    in the output."""
    project = workdir / "project"
    project.mkdir()
    creds = workdir / "fake-creds"
    aws = creds / ".aws"
    aws.mkdir(parents=True)
    (aws / "credentials").write_text(
        f"[default]\naws_access_key_id = {FAKE_AWS_KEY}\n"
        f"aws_secret_access_key = {FAKE_AWS_SECRET}\n")
    gnupg = creds / ".gnupg"
    (gnupg / "private-keys-v1.d").mkdir(parents=True)
    (gnupg / "private-keys-v1.d" / "FAKEKEY.key").write_text(
        "FAKE-PRIVATE-KEY-MATERIAL\n")
    sb = _sandbox_for(project)
    home = Path.home()
    for path, secret in (
            (aws / "credentials", FAKE_AWS_KEY),
            (aws / "credentials", FAKE_AWS_SECRET),
            (gnupg / "private-keys-v1.d" / "FAKEKEY.key",
             "FAKE-PRIVATE-KEY-MATERIAL"),
            (Path("/etc/shadow"), None),
            (Path("/etc/gshadow"), None),
            (home / ".ssh", None),
            (home / ".aws", None),
            (home / ".gnupg", None)):
        rc, out, _err = sb.run(["cat", str(path)], timeout=30)
        assert rc != 0, f"{path} was readable inside the sandbox"
        if secret is not None:
            assert secret not in out
    # Listing the credential directories fails too.
    for d in (aws, gnupg, home / ".ssh", home / ".aws", home / ".gnupg"):
        rc, out, _err = sb.run(["ls", str(d)], timeout=30)
        assert rc != 0 or FAKE_AWS_KEY not in out


def test_real_sandbox_argv_never_binds_sensitive_paths(workdir):
    """REAL (argv construction, no mocks): the sandbox argv never
    binds a sensitive host path into the sandbox — no ~/.ssh, ~/.aws,
    ~/.gnupg, /etc/shadow or /root bind, read-only or otherwise.
    A bind the probe never exercises cannot smuggle credentials in."""
    project = workdir / "project"
    project.mkdir()
    sb = _sandbox_for(project)
    argv, fds = sb._bwrap_argv(["id"])
    for fd in fds:
        os.close(fd)
    joined = "\0".join(argv)
    home = str(Path.home())
    for sensitive in (f"{home}/.ssh", f"{home}/.aws", f"{home}/.gnupg",
                      "/etc/shadow", "/etc/gshadow", "/etc/ssh"):
        assert sensitive not in joined, \
            f"sandbox argv binds sensitive path {sensitive}"
    # No bind (read-only or read-write) of /root at all.
    assert "\0--bind\0/root\0" not in joined
    assert "\0--ro-bind\0/root\0" not in joined


# --- §4 Allowed scan roots respected: server + CLI (REAL) -------------------

def test_real_cli_scan_refuses_each_denied_directory(capsys, monkeypatch,
                                                       tmp_path):
    """REAL: the CLI refuses every denied directory — system dirs and
    the operator's ~/.ssh, plus a path inside a denied dir — with
    exit 2 and 'refusing to scan', before any scan work happens.

    PR #10, fifth check failure: the operator's ~/.ssh does not exist
    on the GitHub runner (/home/runner/.ssh), so cmd_scan's is_dir()
    check fires ("not a directory") before the denied-dir refusal.
    The test therefore uses a fake home containing .ssh — patched via
    both Path.home and $HOME, the two ways the denied list resolves
    the home — so it tests the refusal on any machine, not the
    operator's real home."""
    from vulnora_cli import __main__ as main_mod

    fake_home = tmp_path / "home"
    (fake_home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    denied = ["/etc", "/proc", "/sys", "/dev", "/root",
              str(Path.home() / ".ssh"), "/etc/ssl"]
    for path in denied:
        rc = main_mod.main(["scan", path, "--scanners", "gitleaks"])
        captured = capsys.readouterr()
        assert rc == 2, f"scan of {path} returned {rc}, not 2"
        assert "refusing to scan" in captured.err, \
            f"scan of {path} did not name the refusal: {captured.err[:200]}"


def test_real_unauthenticated_scan_of_denied_path_is_401_not_400(client):
    """REAL: auth precedes path validation. An unauthenticated scan
    request for a denied directory (/etc, /root) is 401 — the caller
    learns nothing about whether the path would be allowed — while
    the same request with a valid bearer reaches the path check
    and is 400."""
    for denied in ("/etc", "/root"):
        resp = client.post("/api/scans", json={"path": denied})
        assert resp.status_code == 401, \
            f"unauthenticated scan of {denied} -> {resp.status_code}"
        resp = client.post(
            "/api/scans", json={"path": denied},
            headers={"Authorization": "Bearer wrong"})
        assert resp.status_code == 401


def test_real_authenticated_scan_of_denied_path_is_400(client, headers,
                                                       fake_cli, workdir,
                                                       monkeypatch):
    """REAL: with a valid bearer, a denied directory is 400 and no
    job is created — the CLI is never invoked for it.

    PR #10, fifth check failure: the operator's ~/.ssh does not exist
    on the GitHub runner (/home/runner/.ssh), so _check_target's
    is_dir() check fires ("not a directory") before the denied-dir
    refusal — a 400 either way, so this test passed for the wrong
    reason there. It therefore uses a fake home containing .ssh
    (patched via both Path.home and $HOME) with the scan roots set to
    the fake home, so the 400 genuinely comes from the denied
    refusal."""
    fake_home = workdir / "home"
    (fake_home / ".ssh").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("VULNORA_SCAN_ROOTS", str(fake_home))
    for denied in ("/etc", "/proc", "/sys", "/dev",
                   str(Path.home() / ".ssh")):
        resp = client.post("/api/scans", json={"path": denied},
                           headers=headers)
        assert resp.status_code == 400, f"{denied} -> {resp.status_code}"
    assert fake_cli == []


# --- §5 Authentication enforced for API-driven scans (REAL) -----------------

def _assert_scan_accepted(resp, project: Path, fake_cli):
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["job_id"]
    assert job_id
    # A 202 can arrive before the worker calls the CLI. start_scan holds
    # SCAN_LOCK from before dispatch until the worker exits.
    if not scan_jobs_mod.SCAN_LOCK.acquire(timeout=10):
        pytest.fail(f"Scan job {job_id} did not finish within 10 seconds")
    scan_jobs_mod.SCAN_LOCK.release()
    assert fake_cli == [(str(project.resolve()), job_id)]


def test_real_api_scan_auth_matrix(client, headers, workdir, fake_cli):
    """REAL (TestClient, real app code): the auth matrix for
    POST /api/scans itself — no credential 401, token in the query
    string 401 (and never echoed), wrong bearer 401, valid bearer
    202 with a job created. Only the authenticated call reaches the
    (fake) CLI."""
    project = _project(workdir)
    body = {"path": str(project)}
    assert client.post("/api/scans", json=body).status_code == 401
    resp = client.post(f"/api/scans?token={TOKEN}", json=body)
    assert resp.status_code == 401
    assert TOKEN not in resp.text
    assert client.post("/api/scans", json=body,
                       headers={"Authorization": "Bearer wrong"}
                       ).status_code == 401
    assert client.post("/api/scans", json=body,
                       headers={"Authorization": "Bearer"}
                       ).status_code == 401
    assert scan_jobs_mod.JOBS.list() == []
    resp = client.post("/api/scans", json=body, headers=headers)
    _assert_scan_accepted(resp, project, fake_cli)


def test_real_api_scan_session_cookie_requires_csrf(client, workdir,
                                                    fake_cli):
    """REAL: a dashboard session (HttpOnly cookie from /api/auth/login)
    may start a scan only with the matching X-Vulnora-CSRF header.
    Without it — or with a wrong one — POST /api/scans is 403 and no
    job is created; with the correct token it is 202."""
    project = _project(workdir)
    body = {"path": str(project)}
    resp = client.post("/api/auth/login", json={"token": TOKEN})
    assert resp.status_code == 200, resp.text
    csrf = resp.json()["csrf_token"]
    set_cookie = resp.headers.get("set-cookie", "")
    assert "vulnora_session=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=lax" in set_cookie
    assert TOKEN not in set_cookie  # the bearer never travels in a cookie
    assert client.post("/api/scans", json=body).status_code == 403
    assert client.post("/api/scans", json=body,
                       headers={"X-Vulnora-CSRF": "wrong"}
                       ).status_code == 403
    assert scan_jobs_mod.JOBS.list() == []
    resp = client.post("/api/scans", json=body,
                       headers={"X-Vulnora-CSRF": csrf})
    _assert_scan_accepted(resp, project, fake_cli)


def test_real_api_scan_bearer_needs_no_csrf(client, headers, workdir,
                                            fake_cli):
    """REAL: a bearer caller needs no CSRF header on POST /api/scans —
    the Authorization header cannot be set by a simple cross-origin
    request, so the CSRF rule applies to session callers only."""
    project = _project(workdir)
    resp = client.post("/api/scans", json={"path": str(project)},
                       headers=headers)
    _assert_scan_accepted(resp, project, fake_cli)


# --- §6 Binary integrity checks run: hash-first gating (REAL) ---------------

def _flip_byte_copy(src: Path, dst: Path) -> Path:
    """Copy a binary and flip one byte in the COPY (never the original)."""
    data = bytearray(src.read_bytes())
    assert len(data) > 100
    data[100] ^= 0xFF
    dst.write_bytes(bytes(data))
    dst.chmod(0o755)
    return dst


def test_real_run_all_scanners_tampered_gitleaks_never_executes(
        fixture_copy, workdir, monkeypatch):
    """REAL: with a tampered Gitleaks binary at the resolved tool path,
    run_all_scanners reports gitleaks `unavailable` with an integrity
    reason, the tampered binary is NEVER executed (no _run call names
    it — the hash fails before the version probe, which is the only
    other exec), and Semgrep still runs and succeeds. The gate is
    hash-first: no fallback to another binary or PATH location."""
    tampered_dir = workdir / "tools"
    tampered_dir.mkdir()
    tampered = _flip_byte_copy(TOOLS / "gitleaks", tampered_dir / "gitleaks")
    monkeypatch.setenv("VULNORA_TOOLS", str(tampered_dir))
    executed: list[str] = []
    orig_run = scanners._run

    def recording_run(cmd, **kw):
        executed.append(cmd[0])
        return orig_run(cmd, **kw)

    monkeypatch.setattr(scanners, "_run", recording_run)
    results = run_all_scanners(fixture_copy, RULES,
                               wanted={"gitleaks", "semgrep"},
                               tmpdir=workdir, sandbox="auto",
                               total_timeout=300)
    gitleaks = results["gitleaks"]
    assert gitleaks.status == STATUS_UNAVAILABLE, gitleaks.detail
    assert "integrity check failed" in gitleaks.detail
    assert "checksum mismatch" in gitleaks.detail
    assert gitleaks.findings == []
    assert str(tampered) not in executed, \
        f"tampered binary was executed: {executed}"
    assert results["semgrep"].status == STATUS_OK, \
        results["semgrep"].detail
    assert len(results["semgrep"].findings) == 2


def test_real_run_all_scanners_substituted_binary_never_executes(
        fixture_copy, workdir, monkeypatch):
    """REAL: a different genuine executable (/bin/true) substituted
    where Gitleaks is expected is refused by the hash gate and never
    executed — the runner reports `unavailable`, not a zero-finding
    success from a binary that 'ran clean'."""
    fake_dir = workdir / "tools"
    fake_dir.mkdir()
    impostor = fake_dir / "gitleaks"
    shutil.copy("/bin/true", impostor)
    impostor.chmod(0o755)
    monkeypatch.setenv("VULNORA_TOOLS", str(fake_dir))
    executed: list[str] = []
    orig_run = scanners._run

    def recording_run(cmd, **kw):
        executed.append(cmd[0])
        return orig_run(cmd, **kw)

    monkeypatch.setattr(scanners, "_run", recording_run)
    results = run_all_scanners(fixture_copy, RULES, wanted={"gitleaks"},
                               tmpdir=workdir, sandbox="auto",
                               total_timeout=300)
    gitleaks = results["gitleaks"]
    assert gitleaks.status == STATUS_UNAVAILABLE, gitleaks.detail
    assert "checksum mismatch" in gitleaks.detail
    assert gitleaks.findings == []
    assert str(impostor) not in executed


# --- §7 Scanner failures recorded honestly -----------------------------------

def test_real_semgrep_with_missing_rules_is_invalid_output_not_ok(workdir):
    """REAL: the real Semgrep runner, pointed at a rules directory
    that does not exist, MUST record `invalid_output` (or `failed`)
    with a detail naming the missing config — never `ok` with zero
    findings, which reads as 'no issues found' instead of 'the
    scanner did not run'. Fixed in the runner (2026-12-02): the
    runner inspects the report's `errors` array, so Semgrep exiting
    7 with `"results": []` and `"errors": [{"message": "WARNING:
    unable to find a config; path ... does not exist"}, ...]` is
    recorded as `invalid_output`, not accepted as a clean run."""
    project = workdir / "project"
    project.mkdir()
    (project / "app.py").write_text("print('hello')\n")
    sb = _sandbox_for(project)
    with sandbox_scope(sb):
        result = run_semgrep(project, workdir / "no-such-rules",
                             tmpdir=workdir)
    assert result.status == STATUS_INVALID_OUTPUT, \
        f"{result.status}: {result.detail}"
    assert result.status != STATUS_OK
    assert result.findings == []
    assert "no report produced" in result.detail or "config" in result.detail


def test_mocked_crashing_runner_recorded_failed_not_ok(
        fixture_copy, workdir, monkeypatch):
    """MOCKED (unit-level, labelled): the scanner process cannot be
    made to crash for real through the production path — the
    integrity gate refuses any substituted binary before it runs —
    so the crash is simulated by making _run raise. The REAL
    orchestration code under test records the crashing runner as
    `failed` with a 'runner crashed' detail and zero findings, and
    the failure is visible in the result instead of being reported
    as successful coverage."""
    def _boom(*a, **k):
        raise RuntimeError("simulated scanner crash")

    monkeypatch.setattr(scanners, "_run", _boom)
    results = run_all_scanners(fixture_copy, RULES, wanted={"gitleaks"},
                               tmpdir=workdir, sandbox="auto",
                               total_timeout=300)
    gitleaks = results["gitleaks"]
    assert gitleaks.status == STATUS_FAILED, gitleaks.detail
    assert gitleaks.detail.startswith("runner crashed:")
    assert "simulated scanner crash" in gitleaks.detail
    assert gitleaks.findings == []
    assert gitleaks.status in scanners.INCOMPLETE_STATUSES


def test_real_cli_partial_scan_is_honest(fixture_copy, workdir, monkeypatch,
                                         capsys):
    """REAL (end-to-end, ~30-60 s): a real CLI scan of the vulnerable
    fixture on this VM is partial — OSV has no offline DBs here, so
    it is unavailable. The CLI must say so honestly: exit code 3,
    a PARTIAL summary line, the saved assessment naming osv-scanner
    in `incomplete_scanners` with an `unavailable` scanner_status,
    and a non-zero finding count from the scanners that did run.
    Absence of OSV coverage is never presented as a clean scan."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    monkeypatch.setenv("VULNORA_REGISTRY_CHECK", "0")
    # The repo fixture ships a pre-existing git-ignored .vulnora with
    # old assessments (34 MB). This is a scratch copy: drop it so the
    # scan is a true first scan and exactly one assessment is written.
    shutil.rmtree(fixture_copy / ".vulnora", ignore_errors=True)
    from vulnora_cli import __main__ as main_mod

    rc = main_mod.main(["scan", str(fixture_copy), "--no-cache",
                        "--scanners", "gitleaks,semgrep,trivy,osv-scanner"])
    captured = capsys.readouterr()
    assert rc == 3, f"expected exit 3 (partial), got {rc}:\n{captured.out[-2000:]}"
    assert "PARTIAL" in captured.out
    assert "osv-scanner" in captured.out
    assessments = list((fixture_copy / ".vulnora" / "assessments").glob("*.json"))
    assert len(assessments) == 1, f"expected 1 assessment, got {assessments}"
    data = json.loads(assessments[0].read_text())
    assert "osv-scanner" in (data.get("incomplete_scanners") or []), \
        data.get("incomplete_scanners")
    osv_status = data["scanner_status"]["osv-scanner"]
    assert osv_status.startswith("unavailable"), osv_status
    assert "offline" in osv_status.lower()
    assert data["summary"]["total"] > 0
    # The scanners that did run are recorded ok with real findings.
    assert data["scanner_status"]["gitleaks"] == "ok"
    assert data["scanner_status"]["semgrep"] == "ok"
    details = data["scanner_details"]["osv-scanner"]
    assert details["status"] == STATUS_UNAVAILABLE
    assert details["findings"] == 0
