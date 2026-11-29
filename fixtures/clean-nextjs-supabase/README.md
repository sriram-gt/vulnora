# Clean fixture (seeded, for testing only)
Same shape as the vulnerable fixture, with the seeded flaws fixed:
auth checks (getUser + ownership) in the Server Action and API route,
RLS enabled with owner-only policies including WITH CHECK, no service-role
key in client code, no NEXT_PUBLIC_ secret, no dangerouslySetInnerHTML,
lodash 4.17.21. It should produce materially fewer findings than the
vulnerable fixture — ideally zero Vulnora-check findings.

