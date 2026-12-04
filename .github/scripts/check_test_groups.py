#!/usr/bin/env python3
"""Guard: every backend test file must be run by exactly one CI job.

CI splits the backend suite by FILE (the repo has no pytest markers
separating unit from integration tests — see docs/CI.md). The file
lists live in the workflow files (``.github/workflows/*.yml``) as
explicit ``tests/test_*.py`` arguments to pytest. This script is the
backstop that keeps that split honest:

* FAIL (exit 1) if a ``tests/test_*.py`` file on disk is referenced by
  NO workflow — a test that CI never runs is a silent gap.
* FAIL (exit 1) if a file is referenced by MORE THAN ONE workflow
  job — a test running twice hides which group actually covers it and
  doubles the slowest part of the suite.
* WARN (exit 0) if a workflow references a file that does not exist
  on disk yet. The Phase 10 workstreams land their test files
  concurrently with this CI work, so a referenced-but-absent file is
  expected until they merge; the pytest run itself will still fail
  loudly (exit code 4) while the file is missing, so this is never a
  silent skip — it is just not this guard's job to fail on it.

Rules for editing the workflows, so this parser stays correct:
* Reference test files only as ``tests/test_<name>.py`` tokens inside
  ``run:`` steps. Do NOT mention a test file path in a workflow
  comment — comments are stripped before parsing, but a path in a
  comment would be silently ignored, which defeats the guard.
* Only ``.github/workflows/*.yml`` is scanned, not docs or scripts.

Usage: ``python3 .github/scripts/check_test_groups.py``
Requires only the standard library.
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
TEST_FILE_RE = re.compile(r"tests/test_[A-Za-z0-9_]+\.py")


def referenced_files() -> Counter:
    """Test-file tokens referenced across all workflow files."""
    counts: Counter = Counter()
    for workflow in sorted((REPO / ".github" / "workflows").glob("*.yml")):
        for line in workflow.read_text().splitlines():
            # Strip YAML comments: a '#' preceded by whitespace (or at
            # line start) begins a comment. No workflow line contains a
            # '#' inside a quoted value.
            code = re.split(r"(?:^|\s)#", line, maxsplit=1)[0]
            for match in TEST_FILE_RE.findall(code):
                counts[match] += 1
    return counts


def main() -> int:
    on_disk = {f"tests/{p.name}" for p in (REPO / "tests").glob("test_*.py")}
    referenced = referenced_files()

    problems: list[str] = []
    for path in sorted(on_disk):
        count = referenced.get(path, 0)
        if count == 0:
            problems.append(f"NOT RUN BY ANY CI JOB: {path}")
        elif count > 1:
            problems.append(f"RUN BY {count} CI JOBS (must be exactly 1): {path}")

    warnings = sorted(set(referenced) - on_disk)
    for path in warnings:
        print(
            f"WARNING: referenced by a workflow but not present on disk yet: {path}\n"
            "  (expected while a concurrent Phase 10 workstream's test file has not\n"
            "   landed; pytest will fail loudly until it does — never a silent skip)"
        )

    if problems:
        print("ERROR: check_test_groups: test-group coverage is broken:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        print(
            "  Fix: add the file to exactly one pytest invocation in\n"
            "  .github/workflows/*.yml (or remove it if the file was deleted).",
            file=sys.stderr,
        )
        return 1

    print(
        f"Test-group coverage OK: {len(on_disk)} test files on disk, "
        f"each referenced exactly once across the workflows."
    )
    if warnings:
        print(f"({len(warnings)} referenced files not on disk yet — see warnings above.)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
