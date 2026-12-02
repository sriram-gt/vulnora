"""Phase 9 H3 regression tests: a symlinked `.vulnora/` must never
redirect scan outputs outside the project.

Decision (fail closed, documented in `store.vulnora_dir`): `.vulnora`
must resolve to exactly `<project>/.vulnora`. A symlink to a directory
INSIDE the project is rejected too — the resolved location must be the
project itself, not merely inside it. An inside-project target is
still a redirection: the target can later be moved, renamed, or itself
symlinked elsewhere, silently moving every scan output, and the only
layout the rest of the code may assume is the literal one.

Coverage:
- scan-level: `vulnora scan` on a project whose `.vulnora` is a
  symlink (outside, and inside the project) exits 2 with no files
  written anywhere — no assessment, no history, no state, no
  identity.key outside (or inside, through the link).
- unit-level: `store.vulnora_dir` accepts a missing or real `.vulnora`
  and rejects a symlink (either direction), a non-directory, and a
  location resolving elsewhere.
- identity-level: `load_or_create_identity_key` on a symlinked
  `.vulnora` returns an ephemeral key and writes nothing outside.
- positive control: a scan on a project with a real `.vulnora`
  succeeds and writes everything inside the project.
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))

from vulnora_cli import __main__ as main_mod
from vulnora_cli.identity import load_or_create_identity_key
from vulnora_cli.sandbox import probe_sandbox
from vulnora_cli.store import VulnoraDirError, vulnora_dir

REPO = Path(__file__).resolve().parents[1]


def _make_project(tmp_path: Path, name: str = "proj") -> Path:
    """A minimal scannable project (no secrets, no frameworks)."""
    root = tmp_path / name
    root.mkdir()
    (root / "app.py").write_text("print('hello')\n")
    return root


def _scan(project: Path, monkeypatch) -> int:
    """Run a gitleaks-only CLI scan with the small-tmp pre-flight floor."""
    monkeypatch.setenv("VULNORA_MIN_TMP_MB", "10")
    return main_mod.main(["scan", str(project), "--scanners", "gitleaks"])


def _tree_files(path: Path) -> list[Path]:
    """All files under `path` (following no symlinks), relative paths."""
    if not path.exists():
        return []
    return sorted(p.relative_to(path) for p in path.rglob("*") if p.is_file())


# --- Scan-level: symlinked .vulnora is rejected before any write ---------
def test_scan_refuses_symlinked_vulnora_dir(tmp_path, monkeypatch, capsys):
    """H3: .vulnora -> symlink to an OUTSIDE dir: exit 2, no files
    appear outside, and no identity.key is created outside (or
    inside, through the link)."""
    project = _make_project(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, project / ".vulnora")
    rc = _scan(project, monkeypatch)
    assert rc == 2
    captured = capsys.readouterr()
    assert ".vulnora" in captured.err
    assert "symlink" in captured.err
    assert _tree_files(outside) == []
    assert not (outside / "identity.key").exists()
    assert not (project / ".vulnora" / "identity.key").exists()
    # Nothing was written through the link: no assessments, history,
    # state, lock, or cache anywhere under the project either.
    assert _tree_files(project) == [Path("app.py")]


def test_scan_refuses_symlinked_vulnora_dir_inside_project(tmp_path, monkeypatch, capsys):
    """H3: .vulnora -> symlink to a dir INSIDE the project is rejected
    too — the resolved location must be the project itself, not merely
    inside it (see the module docstring for why)."""
    project = _make_project(tmp_path)
    target = project / "realdir"
    target.mkdir()
    os.symlink(target, project / ".vulnora")
    rc = _scan(project, monkeypatch)
    assert rc == 2
    captured = capsys.readouterr()
    assert ".vulnora" in captured.err
    assert "symlink" in captured.err
    assert _tree_files(target) == []
    assert not (target / "identity.key").exists()


# --- Unit-level: the vulnora_dir guard ------------------------------------
def test_vulnora_dir_accepts_missing_and_real(tmp_path):
    project = _make_project(tmp_path)
    # Missing: fine (the caller creates it as a real directory).
    assert vulnora_dir(project) == project.resolve() / ".vulnora"
    # Real directory: fine.
    (project / ".vulnora").mkdir()
    assert vulnora_dir(project) == project.resolve() / ".vulnora"


def test_vulnora_dir_rejects_symlink_outside_and_inside(tmp_path):
    project = _make_project(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, project / ".vulnora")
    with pytest.raises(VulnoraDirError, match="symlink"):
        vulnora_dir(project)
    (project / ".vulnora").unlink()
    inside = project / "realdir"
    inside.mkdir()
    os.symlink(inside, project / ".vulnora")
    with pytest.raises(VulnoraDirError, match="symlink"):
        vulnora_dir(project)


def test_vulnora_dir_rejects_non_directory(tmp_path):
    project = _make_project(tmp_path)
    (project / ".vulnora").write_text("not a dir\n")
    with pytest.raises(VulnoraDirError, match="not a directory"):
        vulnora_dir(project)


# --- Identity-level: no key material outside -------------------------------
def test_identity_key_never_created_outside(tmp_path):
    """H3 (identity half): load_or_create_identity_key on a symlinked
    .vulnora returns an ephemeral key and writes nothing outside —
    it degrades instead of failing, per its never-fails contract."""
    project = _make_project(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, project / ".vulnora")
    key, warnings = load_or_create_identity_key(project)
    assert len(key) == 32
    assert any(".vulnora" in w and "symlink" in w for w in warnings)
    assert _tree_files(outside) == []
    assert not (outside / "identity.key").exists()


# --- Positive control: a real .vulnora scans and writes inside ------------
def test_scan_with_real_vulnora_dir_succeeds(tmp_path, monkeypatch):
    """A scan on a project with a normal (real) .vulnora still works,
    and every scan output lands inside the project."""
    if not probe_sandbox().available:
        pytest.skip("sandbox unavailable on this machine")
    project = _make_project(tmp_path)
    rc = _scan(project, monkeypatch)
    assert rc == 0
    vdir = project / ".vulnora"
    assert vdir.is_dir() and not vdir.is_symlink()
    key_path = vdir / "identity.key"
    assert key_path.is_file() and not key_path.is_symlink()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert (vdir / "history.json").is_file()
    assert (vdir / "state.json").is_file()
    assert list((vdir / "assessments").glob("*.json"))
