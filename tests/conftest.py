"""Shared test setup — fixture hermeticity (PR #10, round 3).

The backend suite must pass on a FRESH checkout (a GitHub runner),
not only on a developer machine whose working tree happens to hold
untracked files. Until round 3 the suite silently depended on two
files under fixtures/vulnerable-nextjs-supabase/ that were never
committed (both git-ignored) and existed only on this VM:

* ``.env.local`` — the fake fixture secrets (anon + service-role
  JWTs, AWS documentation example key). Every real scan of the
  fixture expects it: without it Gitleaks finds 0 secrets, the
  service-role/anon canonicals never form, and the severity split
  shifts (6, 20, 21, 4) instead of (5, 21, 21, 4).
* ``.vulnora/identity.key`` — the fixture's pseudonymisation key.
  The canonical IDs the suite pins (service-role 814ff0f2385d19cd,
  anon-key 4cb89a29aea32ec6, secret tokens) are HMACs under this key,
  so a fresh copy that generates a random key produces different
  IDs and the pinned assertions fail. The key is fixture data, not a
  credential for any real system: it only pseudonymises the fake
  fixture secrets, and its derived tokens are already asserted in
  the tests.

This module seeds both files (exact bytes, see below) into the
source fixture directory when they are missing, once per pytest
invocation, so every copytree-based test picks them up. Write-if-
missing only: a developer's local modification is left alone (and
the pinned-ID tests will fail loudly if it changes the secrets).
The files are git-ignored, so seeding never pollutes git status.

A third untracked dependency — the stored assessment read by
test_remediation.py — is fixed differently (a committed golden file,
see tests/fixtures/stored-vulnerable-assessment.json), because the
tests read it by path rather than through a fixture copy.
"""

import os
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
VULN = REPO / "fixtures" / "vulnerable-nextjs-supabase"

# Exact bytes of fixtures/vulnerable-nextjs-supabase/.env.local
# (421 bytes). The values are the documented fake fixture secrets
# already used across the suite: AWS documentation example key,
# single-character-repeat JWT signatures. Nothing here is real.
FIXTURE_ENV_LOCAL = (
    "NEXT_PUBLIC_SUPABASE_URL=https://example.supabase.co\n"
    "NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJhbm9uIn0"
    ".aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
    "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJpc3MiOiJzdXBhYmFzZSIsInJvbGUiOiJzZXJ2aWNlX3JvbGUifQ"
    ".bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n"
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
)

# Exact bytes of fixtures/vulnerable-nextjs-supabase/.vulnora/identity.key
# (64 hex chars + newline, mode 0600). Fixture pseudonymisation key;
# see the module docstring.
FIXTURE_IDENTITY_KEY = (
    "57100993bfabfee305215c476d0697c294707fd0627f1a9f1303294945b10969\n"
)


def _seed(path: Path, content: str, mode: int | None) -> None:
    """Write `content` to `path` when the file is missing (never
    overwrite). Parents are created as needed."""
    if path.is_file():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    if mode is not None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            os.write(fd, content.encode())
        finally:
            os.close(fd)
    else:
        path.write_text(content)


@pytest.fixture(scope="session", autouse=True)
def _seed_vulnerable_fixture_state():
    """Seed the untracked fixture state a fresh checkout lacks."""
    _seed(VULN / ".env.local", FIXTURE_ENV_LOCAL, None)
    _seed(VULN / ".vulnora" / "identity.key", FIXTURE_IDENTITY_KEY, 0o600)
    yield
