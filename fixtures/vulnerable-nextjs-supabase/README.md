# Vulnerable fixture (seeded, for testing only)

Intentionally vulnerable Next.js + Supabase sample. Seeded flaws:
1. Server Action `deleteNote` / `createNote` with no auth or ownership check.
2. API route POST with no auth check.
3. `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY` in `.env.local` (fake JWT) + service-role key used in client code.
4. `dangerouslySetInnerHTML` with user input.
5. `notes` table with RLS disabled; policy `USING (true)`; update policy with no `WITH CHECK`.
6. `lodash 4.17.20` in the lockfile (known vulnerable version, for OSV/Trivy).
7. ~~Fake AWS access key in `.env.local` (for Gitleaks)~~ — CORRECTED 2026-11-29: `.env.local` line 4 is literally `AWS_ACCESS_KEY_ID=<redacted>`; no `AKIA…` key exists in the file, so no AWS finding is correct for the current file. The two real seeded secrets are the anon and service-role Supabase JWTs (lines 2–3), which Gitleaks and Trivy both detect.

All secrets are fake/seeded. Never use this fixture as a real app.

