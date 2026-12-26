![websec-audit, by Hosam Dyab](docs/banner.webp)

# websec-audit

[![CI](https://github.com/HosamDyab/websec-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/websec-audit/actions/workflows/ci.yml)

A passive auditor for the browser-facing security of a website: TLS, security headers, Content-Security-Policy, cookies, CORS and version disclosure. It sends a few ordinary GET requests, no payloads, and has no dependencies outside the Python standard library.

![websec-audit running in a terminal](docs/screenshot.webp)

## Install and run

```bash
pip install git+https://github.com/HosamDyab/websec-audit
websec-audit example.com
```

Output for a deliberately weak local test page (shortened):

```text
Target   http://localhost:8000/
Status   200
Findings 1 high, 4 medium, 2 low, 2 info

HIGH   TLS-001  Page is served over plaintext HTTP  (CWE-319)
       evidence: http://localhost:8000/
       fix:      Serve all content over HTTPS and redirect HTTP permanently.

MEDIUM CKE-002  Cookie 'sessionid' is readable from JavaScript  (CWE-1004)
       evidence: Set-Cookie: sessionid=...
       fix:      Add the HttpOnly attribute.

MEDIUM CSP-003  CSP allows inline scripts  (CWE-79)
       evidence: script-src contains 'unsafe-inline'
       fix:      Move to nonces or hashes and drop 'unsafe-inline'.
```

## How it works

```mermaid
flowchart LR
    T[Target URL] --> F[fetch.py<br/>GET, TLS handshake, security.txt]
    F --> S[(Snapshot)]
    S --> C[checks.py<br/>pure functions]
    C --> R[report.py]
    R --> O1[text]
    R --> O2[JSON]
    R --> O3[Markdown]
    R --> O4[SARIF]
```

All network access happens once and fills a `Snapshot`. The checks only read that object, so every rule can be tested without a network, and adding one means writing a single decorated function.

## What it checks

| Area | Rules |
|---|---|
| Transport | Plain HTTP, missing redirect, certificate errors and expiry, HSTS |
| CSP | Missing or report-only policy, `unsafe-inline`, `unsafe-eval`, broad sources, `base-uri` |
| Browser hardening | Framing, MIME sniffing, referrer leakage, Permissions-Policy |
| Cookies | `Secure`, `HttpOnly`, `SameSite`, rated higher for session cookies |
| CORS | `null` origin, wildcard combined with credentials |
| Disclosure | Version numbers in headers, missing `security.txt` |

Details that reduce false positives: `unsafe-inline` is not reported when a nonce or hash makes browsers ignore it, and a `security.txt` only counts when it is served as plain text. Cookie values never appear in a report.

## Use in a pipeline

```yaml
- run: websec-audit https://staging.example.com --fail-on medium -f sarif -o websec.sarif
```

Exit codes: `0` clean, `1` a finding reached `--fail-on`, `2` the target could not be reached.

## Limits

It reads one page, does not run JavaScript, and does not test for injection or access control flaws. A clean report means the configuration looks sound, not that the application is secure. Audit only systems that you own or have permission to assess.

## Tests

![Test run of websec-audit, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
```

MIT, see [LICENSE](LICENSE).
