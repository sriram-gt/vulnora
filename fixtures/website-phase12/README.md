# Controlled website audit fixtures

The accompanying HTML is original, inert demonstration content. It does not
need to be deployed. The paired integration test serves it over HTTPS on
ephemeral IPv4 loopback and exercises the Vulnora CLI and authenticated API.

| Fixture | Expected result |
| --- | --- |
| Hardened HTML, explicit security headers and cookie flags | Complete, no observed findings; limitations still reported |
| HTML with missing hardening headers, permissive referrer policy, partitioned cookie lacking Secure, declared HTTP stylesheet/password action, a default-GET password form and explicit opener | Complete with specific observed findings; assets and forms never contacted |
| 302 with a destination | Partial; redirect not followed |
| JSON response | Partial; static markup not checked |
| HTTP 503 with an HTML body | Partial; not presented as the requested app's healthy page |
| Test certificate does not match the submitted hostname | Failed; no HTTP request and no findings |
| Missing consent/authentication or a private URL | Rejected before DNS or connection |

Run from the repository root in the normal backend test environment (Python
3.11+, project dependencies, pytest, OpenSSL executable):

```sh
PYTHONPATH=cli python -m pytest -q tests/test_website_phase12_e2e.py
```

All page names are reserved test domains. A fixture-only socket shim checks
the selected address and maps it to the local server. The test generates
temporary TLS credentials and trusts its certificate only in that fixture.
Production URL, certificate and hostname checks are unchanged. Both entry
points must agree on the report apart from the observation timestamp. The review fixture also exercises the CLI medium severity threshold (exit 1) without changing the JSON evidence. These
tests verify the application path in isolation, not public DNS, public CA
trust, Vercel routing or a live customer deployment.
