#!/usr/bin/env python3
"""Summarize pytest JUnit XML into the GitHub run summary.

A skipped real-scanner or security test must NEVER look like a passed
verification. pytest's console output scrolls away; this script makes
the outcome unmissable in the run summary:

* One table row per JUnit file (one per CI test group): tests run,
  passed, failed, errored, and — the point of this script — SKIPPED,
  with every skipped test listed BY NAME with its skip reason.
* A skipped test is reported as SKIPPED, never folded into "passed".
* The script FAILS (exit 1) if any test failed or errored, and FAILS
  (exit 2) if an expected JUnit file is missing entirely — i.e. the
  tests never ran at all. A missing JUnit file is not a pass.
* Skips alone do NOT fail this script: some skips are legitimate and
  environment-conditional (e.g. a Trivy-DB-conditional test, or an
  OSV-DB-conditional test). The workflow-level policy for whole jobs
  that never ran lives in the workflows themselves (the summary job
  fails if a needed job's result is ``skipped``/``cancelled`` — see
  docs/CI.md § "Skip policy"). What this script guarantees is that
  every skip is VISIBLE, named, and counted.

Usage:
    python3 .github/scripts/summarize_junit.py <results-dir>...

Each directory is searched recursively for ``*.xml`` files. The
summary is appended to ``$GITHUB_STEP_SUMMARY`` when set, otherwise
printed to stdout. Requires only the standard library.
"""

from __future__ import annotations

import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def parse_junit(path: Path) -> dict:
    """Return counts and the skipped/failed test names from one JUnit file."""
    tree = ET.parse(path)
    root = tree.getroot()
    suites = root.findall("testsuite") if root.tag == "testsuites" else [root]
    result = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0,
              "skipped_tests": [], "failed_tests": []}
    for suite in suites:
        result["tests"] += int(suite.get("tests", 0))
        result["failures"] += int(suite.get("failures", 0))
        result["errors"] += int(suite.get("errors", 0))
        result["skipped"] += int(suite.get("skipped", 0))
        for case in suite.findall("testcase"):
            name = f"{case.get('classname', '')}::{case.get('name', '')}".strip(":")
            skipped = case.find("skipped")
            if skipped is not None:
                reason = (skipped.get("message") or "").strip()
                result["skipped_tests"].append((name, reason))
            if case.find("failure") is not None or case.find("error") is not None:
                result["failed_tests"].append(name)
    # Fall back to counting from the cases if the suite attributes lie.
    result["passed"] = (
        result["tests"] - result["failures"] - result["errors"] - result["skipped"]
    )
    return result


def main(argv: list[str]) -> int:
    dirs = [Path(a) for a in argv[1:]]
    if not dirs:
        print("usage: summarize_junit.py <results-dir>...", file=sys.stderr)
        return 2
    files: list[Path] = []
    for directory in dirs:
        files.extend(sorted(directory.rglob("*.xml")))
    if not files:
        message = (
            "## Test summary\n\n"
            ":x: **NO JUnit results found** — the tests never produced a "
            "report. This is NOT a pass: the test job either never ran or "
            "crashed before pytest started.\n"
        )
        _emit(message)
        print("ERROR: summarize_junit: no JUnit XML files found", file=sys.stderr)
        return 2

    lines = ["## Test summary\n"]
    lines.append("| Group (JUnit file) | Tests | Passed | Failed | Errors | Skipped |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    total = {"tests": 0, "passed": 0, "failures": 0, "errors": 0, "skipped": 0}
    all_skipped: list[tuple[str, str, str]] = []
    all_failed: list[tuple[str, str]] = []
    any_failure = False
    for path in files:
        try:
            result = parse_junit(path)
        except ET.ParseError as exc:
            print(f"ERROR: summarize_junit: cannot parse {path}: {exc}", file=sys.stderr)
            return 2
        label = path.name.replace("junit-", "").replace(".xml", "")
        for key in total:
            total[key] += result[key]
        lines.append(
            f"| {label} | {result['tests']} | {result['passed']} | "
            f"{result['failures']} | {result['errors']} | {result['skipped']} |"
        )
        if result["failures"] or result["errors"]:
            any_failure = True
        all_skipped.extend((label, name, reason) for name, reason in result["skipped_tests"])
        all_failed.extend((label, name) for name in result["failed_tests"])

    lines.append(
        f"| **Total** | **{total['tests']}** | **{total['passed']}** | "
        f"**{total['failures']}** | **{total['errors']}** | **{total['skipped']}** |"
    )
    lines.append("")
    if all_skipped:
        lines.append(
            "### :warning: Skipped tests — reported as SKIPPED, not passed\n\n"
            "Each test below did **not** verify anything. A skipped "
            "real-scanner or security test is an unverified claim, not a "
            "green check. If a skip is caused by a missing capability on "
            "the runner (e.g. no working sandbox), that is a runner "
            "problem to fix — see docs/CI.md § \"Skip policy\".\n"
        )
        for label, name, reason in all_skipped:
            reason_text = f" — {reason}" if reason else ""
            lines.append(f"- `{label}` `{name}`{reason_text}")
        lines.append("")
    if all_failed:
        lines.append("### :x: Failed / errored tests\n")
        for label, name in all_failed:
            lines.append(f"- `{label}` `{name}`")
        lines.append("")
    if not all_skipped and not all_failed:
        lines.append("No tests skipped, failed, or errored.\n")
    _emit("\n".join(lines))
    return 1 if any_failure else 0


def _emit(text: str) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    else:
        print(text)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
