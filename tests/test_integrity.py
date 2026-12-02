"""Phase 9 integrity tests: scanner binary checksums + hash-checked pip.

Every test asserts the FAILURE MODE explicitly (status / reason), not
just that an exception is raised somewhere: an integrity failure must
make the scanner ``unavailable`` with a clear reason, and must NEVER
silently fall back to an unverified binary.

Binary tests use the real ``tools/`` binaries and the real manifest
(``tools/checksums.json``) unless a test deliberately mutates a COPY —
the real binaries are never modified (a flipped byte goes into a
``tmp_path`` copy only).

The pip tests exercise the real pip mechanism on one tiny package
(tomli, 13 kB) in a scratch venv: a full 31-package install of
``requirements-semgrep-hashed.txt`` was verified manually during
Phase 9 (see docs/DEPENDENCY-INTEGRITY.md) and is asserted here
structurally (every entry pinned + hashed). The pip tests need network
access to PyPI.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import integrity, scanners
from vulnora_cli.integrity import (
    IntegrityResult,
    load_manifest,
    sha256_file,
    verify_all,
    verify_binary,
    verify_scanner_tool,
    verify_semgrep,
)
from vulnora_cli.scanners import STATUS_OK, STATUS_UNAVAILABLE

REPO = Path(__file__).resolve().parents[1]
TOOLS = REPO / "tools"
MANIFEST_PATH = TOOLS / "checksums.json"
HASHED_REQUIREMENTS = REPO / "requirements-semgrep-hashed.txt"


def _real_manifest() -> dict:
    manifest = load_manifest(MANIFEST_PATH)
    assert manifest is not None, "real manifest must load"
    return copy.deepcopy(manifest)


def _flip_byte_copy(src: Path, dst: Path) -> Path:
    """Copy a binary and flip one byte in the COPY (never the original)."""
    data = bytearray(src.read_bytes())
    assert len(data) > 100
    data[100] ^= 0xFF
    dst.write_bytes(bytes(data))
    dst.chmod(0o755)
    return dst


# --- Binary checksum verification ----------------------------------------

def test_correct_binary_checksum_passes():
    result = verify_binary("gitleaks", TOOLS / "gitleaks")
    assert result.ok is True
    assert result.status == "ok"
    assert "8.30.1" in result.detail


def test_all_real_binaries_and_semgrep_verify():
    results = verify_all()
    assert set(results) == {"gitleaks", "trivy", "osv-scanner", "semgrep"}
    for name, result in results.items():
        assert result.ok is True, f"{name}: {result.status} {result.detail}"
        assert result.status == "ok"


def test_modified_binary_fails_verification(tmp_path):
    tampered = _flip_byte_copy(TOOLS / "gitleaks", tmp_path / "gitleaks")
    assert sha256_file(tampered) != sha256_file(TOOLS / "gitleaks")
    result = verify_binary("gitleaks", tampered)
    assert result.ok is False
    assert result.status == "mismatch"
    assert "checksum mismatch" in result.detail
    assert "will not be executed" in result.detail


def test_missing_checksum_entry_is_unverified_fail_closed():
    manifest = _real_manifest()
    del manifest["binaries"]["trivy"]
    result = verify_binary("trivy", TOOLS / "trivy", manifest=manifest)
    assert result.ok is False
    assert result.status == "missing"
    assert "no checksum entry" in result.detail
    assert "unverified" in result.detail


def test_unverified_manifest_entry_is_rejected():
    manifest = _real_manifest()
    manifest["binaries"]["osv-scanner"]["status"] = "unverified"
    result = verify_binary("osv-scanner", TOOLS / "osv-scanner",
                           manifest=manifest)
    assert result.ok is False
    assert result.status == "unverified"


def test_missing_manifest_fails_closed(tmp_path):
    result = verify_binary("gitleaks", TOOLS / "gitleaks",
                           manifest_path=tmp_path / "no-such-manifest.json")
    assert result.ok is False
    assert result.status == "manifest_missing"


def test_missing_binary_reports_not_found_and_is_not_ok(tmp_path):
    """L5: a resolved path that does not exist reports `not_found`
    with ok=False. `ok` means "verified safe to execute" — a file
    that is not there was not verified, so no caller may treat `ok`
    as permission to execute whatever appears at the path later
    (TOCTOU). The status string is unchanged from the old behaviour;
    only the ok flag changed."""
    missing = tmp_path / "no-such-gitleaks"
    result = verify_binary("gitleaks", missing)
    assert result.ok is False
    assert result.status == "not_found"
    assert "not present" in result.detail
    # Same through the dispatcher, including a None tool path.
    for tool_path in (None, str(missing)):
        result = verify_scanner_tool("gitleaks", tool_path)
        assert result.ok is False
        assert result.status == "not_found"


def test_incorrect_version_is_rejected():
    # Same binary (hash matches), but the manifest pins a version the
    # binary does not report: the post-hash version probe must reject it.
    manifest = _real_manifest()
    manifest["binaries"]["gitleaks"]["version"] = "9.99.9"
    result = verify_binary("gitleaks", TOOLS / "gitleaks", manifest=manifest)
    assert result.ok is False
    assert result.status == "version_mismatch"
    assert "9.99.9" in result.detail


def test_unexpected_executable_at_expected_path_is_rejected(tmp_path):
    # A different real executable where gitleaks is expected: /bin/true
    # and even another genuine scanner binary (trivy) must both fail.
    for src in (Path("/bin/true"), TOOLS / "trivy"):
        impostor = tmp_path / f"fake-{src.name}"
        shutil.copy(src, impostor)
        impostor.chmod(0o755)
        result = verify_binary("gitleaks", impostor)
        assert result.ok is False
        assert result.status == "mismatch", f"{src} passed as gitleaks"


def test_semgrep_pinned_version_matches_installed():
    result = verify_semgrep()
    assert result.ok is True
    assert result.status == "ok"
    assert "1.79.0" in result.detail


def test_semgrep_wrong_pinned_version_is_rejected():
    manifest = _real_manifest()
    manifest["binaries"]["semgrep"]["version"] = "9.9.9"
    result = verify_semgrep(manifest=manifest)
    assert result.ok is False
    assert result.status == "version_mismatch"
    assert "9.9.9" in result.detail


# --- Runner-level: failure mode, no silent fallback ----------------------

def test_runner_refuses_tampered_binary_without_fallback(tmp_path, monkeypatch):
    """A tampered gitleaks at the resolved path -> unavailable with an
    integrity reason, and the scanner is NEVER executed (a _run call
    would raise here). No fallback to any other binary is attempted."""
    tampered_dir = tmp_path / "tools"
    tampered_dir.mkdir()
    _flip_byte_copy(TOOLS / "gitleaks", tampered_dir / "gitleaks")
    monkeypatch.setenv("VULNORA_TOOLS", str(tampered_dir))

    def _must_not_run(*a, **k):
        raise AssertionError("tampered binary must never be executed")

    monkeypatch.setattr(scanners, "_run", _must_not_run)
    result = scanners.run_gitleaks(tmp_path)
    assert result.status == STATUS_UNAVAILABLE
    assert result.detail.startswith("integrity check failed:")
    assert "checksum mismatch" in result.detail
    assert result.findings == []


def test_runner_runs_verified_binary(tmp_path, monkeypatch):
    """The real binary passes the gate and the runner proceeds: a stubbed
    _run writing a valid empty report yields an ok result."""
    def fake_run(cmd, timeout=180, deadline=None, tmpdir=None):
        out = Path([a for a in cmd if a.endswith(".json")][0])
        out.write_text("[]")
        return 0, "", ""

    monkeypatch.setattr(scanners, "_run", fake_run)
    result = scanners.run_gitleaks(tmp_path)
    assert result.status == STATUS_OK
    assert result.findings == []


def test_runner_gate_failure_is_unavailable_not_a_crash(tmp_path, monkeypatch):
    """Wiring: whatever verify_scanner_tool reports as failed becomes an
    explicit `unavailable` result; the scanner is not executed and the
    runner does not raise."""
    monkeypatch.setattr(
        scanners, "verify_scanner_tool",
        lambda name, tool, **k: IntegrityResult(
            False, "mismatch", "simulated checksum mismatch"))

    def _must_not_run(*a, **k):
        raise AssertionError("scanner must never be executed after a "
                             "failed integrity check")

    monkeypatch.setattr(scanners, "_run", _must_not_run)
    result = scanners.run_trivy(tmp_path)
    assert result.status == STATUS_UNAVAILABLE
    assert result.detail == ("integrity check failed: "
                             "simulated checksum mismatch")


def test_runner_reports_unavailable_when_binary_vanishes(tmp_path, monkeypatch):
    """L5: a resolved path that disappears before the gate is
    `unavailable` with an integrity reason — the gate fails closed
    instead of letting exec fail on its own."""
    monkeypatch.setattr(scanners, "resolve_tool",
                        lambda name: str(tmp_path / "gone"))
    result = scanners.run_gitleaks(tmp_path)
    assert result.status == STATUS_UNAVAILABLE
    assert "integrity check failed" in result.detail
    assert "not present" in result.detail


def test_missing_binary_still_reports_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(scanners, "resolve_tool", lambda name: None)
    result = scanners.run_gitleaks(tmp_path)
    assert result.status == STATUS_UNAVAILABLE
    assert "not found" in result.detail


def test_resolve_tool_canonicalises_dotdot_paths(tmp_path, monkeypatch):
    """Phase 9 integration: resolve_tool must return a canonical path.

    When the CLI is invoked via a path containing ".." (e.g.
    ``../.venv/bin/python`` from cli/), sys.executable preserves the
    ".." verbatim and the venv candidate inherits it. The host kernel
    resolves ".." fine, but inside the bubblewrap sandbox only the
    REAL paths are bound (tools/, .venv/) — a ".." path traversing an
    unbound directory fails to exec ("No such file or directory") and
    the scanner then reports the misleading "no report produced".
    """
    real_dir = tmp_path / "tools"
    real_dir.mkdir()
    shutil.copy(TOOLS / "gitleaks", real_dir / "gitleaks")
    (tmp_path / "sub").mkdir()
    dotted = tmp_path / "sub" / ".." / "tools"
    monkeypatch.setenv("VULNORA_TOOLS", str(dotted))
    resolved = scanners.resolve_tool("gitleaks")
    assert resolved is not None
    assert ".." not in resolved
    assert resolved == str((real_dir / "gitleaks").resolve())


# --- Hash-checked pip installation ---------------------------------------
# These exercise real pip in a scratch venv against PyPI, on one tiny
# package (tomli, 13 kB). The full 31-package semgrep lockfile was
# verified the same way during Phase 9; here its structure is asserted.

def test_locked_requirements_file_is_fully_pinned_and_hashed():
    text = HASHED_REQUIREMENTS.read_text()
    assert "semgrep==1.79.0" in text
    entries: list[tuple[str, int]] = []
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if line.startswith("    --hash="):
            assert current is not None
            name, n = entries[-1]
            entries[-1] = (name, n + 1)
        elif not line.startswith(" "):
            name = line.split(" ")[0].rstrip("\\")
            assert "==" in name, f"unpinned entry: {name}"
            entries.append((name, 0))
            current = name
    assert len(entries) == 31, f"expected 31 locked packages, got {len(entries)}"
    unhashed = [name for name, n in entries if n == 0]
    assert unhashed == [], f"entries without hashes: {unhashed}"


@pytest.fixture(scope="module")
def empty_venv(tmp_path_factory):
    """A scratch venv with nothing installed (pip resolves/downloads
    for real, instead of short-circuiting on 'already satisfied')."""
    venv_dir = tmp_path_factory.mktemp("empty-venv")
    proc = subprocess.run([sys.executable, "-m", "venv", str(venv_dir)],
                          capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        pytest.skip(f"could not create scratch venv: {proc.stderr[:200]}")
    return venv_dir / "bin" / "pip"


def _pip(pip: Path, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run([str(pip), *args], capture_output=True,
                          text=True, timeout=180)


def test_install_without_hashes_refuses(empty_venv, tmp_path):
    req = tmp_path / "nohash.txt"
    req.write_text("tomli==2.0.2\n")
    proc = _pip(empty_venv, ["install", "--dry-run", "--require-hashes",
                             "-r", str(req)])
    assert proc.returncode != 0
    assert "Hashes are required in --require-hashes mode" in proc.stderr


def test_modified_dependency_artifact_hash_mismatch(empty_venv, tmp_path):
    req = tmp_path / "badhash.txt"
    req.write_text(
        "tomli==2.0.2 \\\n"
        "    --hash=sha256:0000000000000000000000000000000000000000000000000000000000000000\n")
    proc = _pip(empty_venv, ["install", "--dry-run", "--require-hashes",
                             "-r", str(req)])
    assert proc.returncode != 0
    combined = proc.stdout + proc.stderr
    assert "Expected sha256 0000000000000000000000000000000000000000000000000000000000000000" in combined
    assert "Got        2ebe24485c53d303f690b0ec092806a085f07af5a5aa1464f3931eec36caaa38" in combined


def test_correct_hashes_install_dry_run(empty_venv, tmp_path):
    req = tmp_path / "goodhash.txt"
    req.write_text(
        "tomli==2.0.2 \\\n"
        "    --hash=sha256:2ebe24485c53d303f690b0ec092806a085f07af5a5aa1464f3931eec36caaa38 \\\n"
        "    --hash=sha256:d46d457a85337051c36524bc5349dd91b1877838e2979ac5ced3e710ed8a60ed\n")
    proc = _pip(empty_venv, ["install", "--dry-run", "--require-hashes",
                             "-r", str(req)])
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "Would install tomli-2.0.2" in proc.stdout
