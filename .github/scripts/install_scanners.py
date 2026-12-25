#!/usr/bin/env python3
"""Install the pinned scanner binaries for CI (Phase 10 §9).

The scanner binaries in ``tools/`` are NOT committed to git (see
``.gitignore``: ``tools/*`` except ``tools/checksums.json``), so CI must
download them. This script is the ONLY place that downloads scanners,
and it is fail-closed:

* Versions and SHA-256 hashes come from ``tools/checksums.json``
  (Phase 9 dependency integrity) — never from an unpinned "latest"
  URL and never from a hardcoded hash in this script. A bump of a
  pinned scanner version is a change to the manifest, reviewed like
  any other change.
* Every downloaded artifact is hash-checked BEFORE extraction, and
  every extracted binary is hash-checked BEFORE it is left in place.
  Any mismatch, any missing manifest entry, any manifest entry whose
  ``status`` is not ``"verified"``, or any download failure exits
  non-zero with a clear message. There is no fallback to another
  binary, another path, or a PATH lookup.
* If a binary already exists in ``tools/`` and its hash matches the
  manifest, the download is skipped (idempotent reruns, e.g. after a
  cache restore) — but the hash is still verified.

Pinned versions (from the manifest at the time this script was
written; the manifest is authoritative, these are documentation):
Gitleaks 8.30.1, Trivy 0.76.2, OSV-Scanner 2.7.1. Semgrep is NOT
handled here — it is a pip package, installed hash-pinned via
``pip install --require-hashes -r requirements-semgrep-hashed.txt``
(see the setup-vulnora composite action).

Usage: ``python3 .github/scripts/install_scanners.py [--tools-dir tools]``
Exit code 0 means every binary is present, hash-verified, executable,
and reports the pinned version. Anything else is a loud failure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

# Download URLs are built from the pinned version in the manifest.
# The artifact file names below are the vendors' release file names
# for the pinned versions; the manifest records the same names.
URL_TEMPLATES = {
    "gitleaks": (
        "https://github.com/gitleaks/gitleaks/releases/download/"
        "v{version}/{artifact}"
    ),
    "trivy": (
        "https://github.com/aquasecurity/trivy/releases/download/"
        "v{version}/{artifact}"
    ),
    "osv-scanner": (
        "https://github.com/google/osv-scanner/releases/download/"
        "v{version}/{artifact}"
    ),
}

# How to confirm the installed binary really is the pinned release.
# (artifact_sha256 + binary_sha256 already prove this; the version
# probe is a second, independent assertion, mirroring
# cli/vulnora_cli/integrity.py.)
VERSION_ARGS = {
    "gitleaks": ["version"],
    "trivy": ["--version"],
    "osv-scanner": ["--version"],
}


def fail(message: str) -> "SystemExit":
    """Print a loud error and abort (raises SystemExit, never returns)."""
    print(f"ERROR: install_scanners: {message}", file=sys.stderr)
    raise SystemExit(1)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, dest: Path) -> None:
    print(f"  downloading {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "vulnora-ci/1.0"})
    try:
        with urllib.request.urlopen(request, timeout=300) as response, dest.open("wb") as fh:
            shutil.copyfileobj(response, fh)
    except Exception as exc:  # noqa: BLE001 - any failure is fatal here
        fail(f"download failed for {url}: {exc}")


def install_one(name: str, entry: dict, repo: Path, tools_dir: Path, tmp: Path) -> None:
    version = entry.get("version")
    artifact = entry.get("artifact")
    artifact_sha = entry.get("artifact_sha256")
    binary_sha = entry.get("binary_sha256")
    status = entry.get("status")
    if not version or not artifact or not artifact_sha or not binary_sha:
        fail(f"manifest entry for {name!r} is incomplete: {entry!r}")
    if status != "verified":
        fail(
            f"manifest entry for {name!r} has status {status!r}, not 'verified' — "
            "refusing to install an unverified scanner"
        )

    target = tools_dir / name
    if target.is_file() and sha256_file(target) == binary_sha:
        print(f"{name} {version}: already present in tools/, hash verified — skipping download")
    else:
        if target.exists():
            print(f"{name}: existing binary does NOT match the manifest hash — re-downloading")
        url = URL_TEMPLATES[name].format(version=version, artifact=artifact)
        downloaded = tmp / artifact
        download(url, downloaded)
        actual_artifact_sha = sha256_file(downloaded)
        if actual_artifact_sha != artifact_sha:
            fail(
                f"{name} {version}: artifact SHA-256 mismatch\n"
                f"  expected: {artifact_sha}\n"
                f"  actual:   {actual_artifact_sha}\n"
                "  The downloaded file is NOT the pinned release. Aborting."
            )
        print(f"{name} {version}: artifact SHA-256 verified")
        if artifact.endswith(".tar.gz"):
            with tarfile.open(downloaded, "r:gz") as archive:
                # The pinned tarballs contain exactly one top-level binary
                # named after the tool; extract only that member.
                try:
                    member = archive.getmember(name)
                except KeyError:
                    fail(f"{name}: tarball does not contain a {name!r} member")
                archive.extract(member, path=tmp, filter="data")
            extracted = tmp / name
        else:
            # Bare binary release (osv-scanner): the artifact IS the binary.
            extracted = downloaded
        if sha256_file(extracted) != binary_sha:
            fail(
                f"{name} {version}: extracted binary SHA-256 mismatch\n"
                f"  expected: {binary_sha}\n"
                f"  actual:   {sha256_file(extracted)}\n"
                "  The extracted binary is NOT the pinned release. Aborting."
            )
        shutil.copyfile(extracted, target)
        print(f"{name} {version}: binary SHA-256 verified")

    target.chmod(0o755)
    probe = subprocess.run(
        [str(target), *VERSION_ARGS[name]],
        capture_output=True, text=True, timeout=60,
    )
    probe_text = (probe.stdout + probe.stderr).strip()
    if probe.returncode != 0 or version not in probe_text:
        fail(
            f"{name}: version probe failed (rc={probe.returncode}). "
            f"Expected {version!r} in output, got: {probe_text[:300]!r}"
        )
    print(f"{name} {version}: version probe OK ({probe_text.splitlines()[0][:120]})")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools-dir", default="tools")
    args = parser.parse_args()

    repo = Path(__file__).resolve().parents[2]
    tools_dir = (repo / args.tools_dir).resolve()
    manifest_path = repo / "tools" / "checksums.json"
    if not manifest_path.is_file():
        print(f"ERROR: install_scanners: manifest not found: {manifest_path}", file=sys.stderr)
        return 1
    manifest = json.loads(manifest_path.read_text())
    binaries = manifest.get("binaries", {})
    missing = [name for name in URL_TEMPLATES if name not in binaries]
    if missing:
        print(
            f"ERROR: install_scanners: manifest has no entry for: {', '.join(missing)}",
            file=sys.stderr,
        )
        return 1

    tools_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vulnora-scanners-") as tmpdir:
        tmp = Path(tmpdir)
        for name in URL_TEMPLATES:
            install_one(name, binaries[name], repo, tools_dir, tmp)

    print("All pinned scanner binaries installed and hash-verified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
