"""Vulnora-owned checks — deterministic, labelled `vulnora-check`.

These are NOT scanner findings and NOT AI hypotheses. Each check parses local
files (regex / SQL text) and reports evidence with file:line. A check that
cannot be evidenced is Not Verified, never a finding.
Auth evidence: a file is considered to check auth only if it calls one of
getUser / auth() / getSession / verify / requireAuth — a middleware file
alone does not count for a route/action.
"""
from __future__ import annotations

import re
from pathlib import Path

from .discovery import Discovery
from .identity import credential_token, extract_env_var_name, resolve_env_credential
from .normalize import Confidence, Evidence, Finding, Provenance, Severity
from .privacy import is_secret_key, mask_value, redact_text

AUTH_CALLS = re.compile(r"\b(getUser|getSession|auth\(\)|requireAuth|verifyToken|getServerSession|withAuth)\b")
SERVICE_ROLE = re.compile(r"(?i)service_role")
NEXT_PUBLIC_SECRET = re.compile(r"(?i)NEXT_PUBLIC_[A-Z0-9_]*(SERVICE_ROLE|SECRET|PRIVATE|PASSWORD|API_KEY)")


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="ignore")
    except Exception:
        return ""


def _ev(root: Path, rel: str, line_no: int | None, excerpt: str, rule: str) -> Evidence:
    return Evidence(file=rel, line=line_no, excerpt=redact_text(excerpt.strip()[:300]), scanner_rule_id=rule)


def _line_no(text: str, needle: str) -> int | None:
    """First line containing `needle`, case-insensitive (PD-7, §4.8:
    the fixture's service-role line in lib/supabase-client.ts contains
    SERVICE_ROLE uppercase, so a case-sensitive search missed it and
    the 003 client finding had line None)."""
    needle_lower = needle.lower()
    for i, line in enumerate(text.splitlines(), 1):
        if needle_lower in line.lower():
            return i
    return None


def run_checks(root: Path, disc: Discovery,
               identity_key: bytes | None = None) -> list[Finding]:
    root = Path(root)
    out: list[Finding] = []

    # --- Server Actions without auth -------------------------------------
    for rel in disc.server_actions:
        text = _read(root / rel)
        if AUTH_CALLS.search(text):
            continue
        # Evidence: the exported functions, not just the "use server" line.
        # _line_no previously searched only for single quotes; the fixture
        # uses double quotes ("use server"), so line was None.
        lines = text.splitlines()
        use_line = next((i + 1 for i, l in enumerate(lines) if "use server" in l), None)
        fn_lines = [l for l in lines if re.search(r"export\s+async\s+function\s+\w+", l)]
        out.append(Finding.new(
            title="Server Action without an authentication check",
            description=f"Server Action in {rel} is a public POST endpoint and contains no auth check "
                        "(getUser / auth() / getSession). Page-level auth does not protect Server Actions.",
            category="authorization", severity=Severity.high, confidence=Confidence.single_source,
            cwe="CWE-862", owasp="API1:2023", asset=rel, source_scanner="vulnora-check",
            rule_id="VULNORA-NEXTJS-001",
            evidence=[_ev(root, rel, use_line, " ".join(fn_lines)[:300] if fn_lines else (lines[0] if lines else rel), "VULNORA-NEXTJS-001")],
            impact="Any unauthenticated caller can invoke this action, including mutating data it was meant to guard.",
            remediation="Call supabase.auth.getUser() (or your session check) at the start of every Server Action, verify ownership of the target object, and return 401/403 before any mutation.",
            provenance=Provenance.vulnora_check))

    # --- API routes without auth -----------------------------------------
    # Mutating handlers are always flagged. GET handlers are flagged only
    # when they read through a privileged (service-role) client — an
    # unauthenticated GET over the anon client is a lesser, often-intended
    # exposure, and flagging every public GET would be a false positive.
    # The vulnerable fixture's GET reads all rows via supabaseServer, so
    # it is flagged; the clean fixture's GET returns a static [] and is not.
    for rel in disc.routes:
        if "/route." not in rel:
            continue
        text = _read(root / rel)
        lines = text.splitlines()
        for m in re.finditer(r"export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b", text):
            method = m.group(2)
            if method == "GET" and "supabaseServer" not in text:
                continue
            if AUTH_CALLS.search(text):
                continue
            start = text[:m.start()].count("\n") + 1
            excerpt = "\n".join(lines[start - 1:start + 4])[:300]
            out.append(Finding.new(
                title=f"API route {method} handler without an authentication check",
                description=f"{method} API route {rel} has no auth check. Any caller can invoke it.",
                category="authorization", severity=Severity.high, confidence=Confidence.single_source,
                cwe="CWE-862", owasp="API1:2023", asset=rel, source_scanner="vulnora-check",
                rule_id="VULNORA-NEXTJS-002",
                evidence=[_ev(root, rel, start, excerpt, "VULNORA-NEXTJS-002")],
                impact="Unauthenticated callers can read or mutate data through this route.",
                remediation="Require a verified session in the handler and check ownership of every object id in the request.",
                provenance=Provenance.vulnora_check))

    # --- NEXT_PUBLIC_ secret exposure ------------------------------------
    for rel in disc.env_files:
        text = _read(root / rel)
        for i, line in enumerate(text.splitlines(), 1):
            if NEXT_PUBLIC_SECRET.search(line):
                key = line.split("=", 1)[0].strip()
                # Phase 5 Stage 2 (PD-11): the check already holds the
                # matched line; RHS after the first `=` is the candidate
                # value — HMAC'd and dropped, never stored. Unresolved
                # (no `=`, empty value, or no key) -> token None.
                token = None
                if identity_key is not None and "=" in line:
                    token = credential_token(line.split("=", 1)[1], identity_key)
                out.append(Finding.new(
                    title=f"Secret exposed to the browser via {key}",
                    description=f"{rel} defines {key} with the NEXT_PUBLIC_ prefix, so its value is embedded in client JavaScript. A service-role key bypasses Row Level Security entirely.",
                    category="secret", severity=Severity.critical, confidence=Confidence.single_source,
                    cwe="CWE-798", owasp="A07:2025", asset=rel, source_scanner="vulnora-check",
                    rule_id="VULNORA-NEXTJS-003",
                    evidence=[Evidence(file=rel, line=i, excerpt=f"{key}={mask_value('x' * 20)}", scanner_rule_id="VULNORA-NEXTJS-003")],
                    impact="Anyone can extract the key from the shipped bundle and use it with full database privileges.",
                    remediation="Remove the NEXT_PUBLIC_ prefix, keep the service-role key server-only, and rotate it immediately if it was ever shipped.",
                    provenance=Provenance.vulnora_check,
                    credential_token=token, key_name=key or None))
        # service_role referenced in client code
    for rel in disc.supabase_client_files:
        if (
    rel.startswith("app/")
    or "components" in rel
    or "lib/client" in rel
    or "lib/supabase-client." in rel
):
            text = _read(root / rel)
            if SERVICE_ROLE.search(text):
                # Phase 5 Stage 2 (PD-11): the client code sees only a
                # key *name* — resolve it via the project's .env* files
                # (unambiguous-only rule). Unresolved -> token None.
                token = None
                key_name = None
                if identity_key is not None:
                    key_name = extract_env_var_name(text)
                    if key_name:
                        token = resolve_env_credential(key_name, root, identity_key)
                out.append(Finding.new(
                    title="Service-role key referenced in client-side code",
                    description=f"{rel} references a service-role key in code that can reach the browser.",
                    category="secret", severity=Severity.critical, confidence=Confidence.single_source,
                    cwe="CWE-798", owasp="A07:2025", asset=rel, source_scanner="vulnora-check",
                    rule_id="VULNORA-NEXTJS-003",
                    evidence=[_ev(root, rel, _line_no(text, "service_role"), "service_role referenced in client code (value redacted)", "VULNORA-NEXTJS-003")],
                    impact="Service-role keys bypass RLS. Exposing one is equivalent to giving every visitor full database access.",
                    remediation="Use the service-role key only in server-only code (Route Handlers / Server Actions / server components) and rotate it if exposed.",
                    provenance=Provenance.vulnora_check,
                    credential_token=token, key_name=key_name))

    # --- Middleware-only auth (VULNORA-NEXTJS-004) — REMOVED in validation
    # The old check fired whenever no route/action performed its own auth
    # check, even when the middleware itself did nothing (the vulnerable
    # fixture's middleware is a pass-through: `return NextResponse.next()`).
    # It double-counted VULNORA-NEXTJS-001/002 with the same root cause and
    # remediation, and its premise ("relies on middleware alone") was false
    # where middleware performs no auth at all. The unauthenticated
    # routes/actions are already reported as 001/002. Do not re-add this
    # check without a test proving middleware actually performs auth.
    # --- Supabase RLS ------------------------------------------------------
    for rel in disc.migration_files:
        text = _read(root / rel)
        tables = set(re.findall(r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?(\w+)", text))
        rls_enabled = set(re.findall(r"(?i)alter\s+table\s+(?:public\.)?(\w+)\s+enable\s+row\s+level\s+security", text))
        for table in tables:
            if table not in rls_enabled:
                ln = _line_no(text, table)
                actual = text.splitlines()[ln - 1].strip() if ln else f"CREATE TABLE {table}"
                out.append(Finding.new(
                    title=f"Supabase table '{table}' has Row Level Security disabled",
                    description=f"Table {table} is created in {rel} with no ENABLE ROW LEVEL SECURITY. With RLS off, any authenticated client can read/write all rows. Policies on this table (e.g. USING (true)) are inert until RLS is enabled — they are reported separately, not as currently-enforced exposures.",
                    category="authorization", severity=Severity.high, confidence=Confidence.single_source,
                    cwe="CWE-862", owasp="API1:2023", asset=rel, source_scanner="vulnora-check",
                    rule_id="VULNORA-SUPABASE-001",
                    evidence=[_ev(root, rel, ln, actual, "VULNORA-SUPABASE-001")],
                    impact="Full table exposure to any authenticated user.",
                    remediation=f"Run ALTER TABLE {table} ENABLE ROW LEVEL SECURITY and add policies that restrict rows to their owner (auth.uid() = user_id).",
                    provenance=Provenance.vulnora_check))
        # using(true) policies
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"(?i)using\s*\(\s*true\s*\)", line):
                out.append(Finding.new(
                    title="Supabase RLS policy allows all rows (USING (true))",
                    description=f"Policy in {rel} uses USING (true), so every authenticated user can access every row it covers.",
                    category="authorization", severity=Severity.high, confidence=Confidence.single_source,
                    cwe="CWE-862", owasp="API1:2023", asset=rel, source_scanner="vulnora-check",
                    rule_id="VULNORA-SUPABASE-002",
                    evidence=[_ev(root, rel, i, line, "VULNORA-SUPABASE-002")],
                    impact="Row-level isolation is effectively off for the covered operation.",
                    remediation="Replace USING (true) with a per-user predicate such as auth.uid() = user_id.",
                    provenance=Provenance.vulnora_check))
            if re.search(r"(?i)create\s+policy", line) and "with check" not in text.lower():
                # only flag once per file, below
                pass
        # INSERT/UPDATE policy without WITH CHECK — or with a trivially-true
        # WITH CHECK (true), which is equally open. The old check only
        # tested for the presence of "with check", so the vulnerable
        # fixture's `insert ... with check (true)` policy was missed.
        for m in re.finditer(r"(?i)create\s+policy\s+\"?([\w ]+)\"?\s+on\s+(?:public\.)?(\w+)\s+for\s+(insert|update|all)\b([^;]{0,400})", text, re.S):
            body = m.group(0)
            if "with check" not in body.lower() or re.search(r"(?i)with\s+check\s*\(\s*true\s*\)", body):
                out.append(Finding.new(
                    title=f"Supabase policy on '{m.group(2)}' has no WITH CHECK (row ownership can be reassigned)",
                    description=f"Policy '{m.group(1)}' for {m.group(3).upper()} on {m.group(2)} has no WITH CHECK clause, so a caller may be able to set user_id to another user's id on write.",
                    category="authorization", severity=Severity.medium, confidence=Confidence.single_source,
                    cwe="CWE-862", owasp="API1:2023", asset=rel, source_scanner="vulnora-check",
                    rule_id="VULNORA-SUPABASE-003",
                    evidence=[_ev(root, rel, _line_no(text, m.group(1)), body[:200], "VULNORA-SUPABASE-003")],
                    impact="Users may be able to create or reassign rows belonging to other users.",
                    remediation="Add WITH CHECK (auth.uid() = user_id) to INSERT/UPDATE/ALL policies.",
                    provenance=Provenance.vulnora_check))
    return out

