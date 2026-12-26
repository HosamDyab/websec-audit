"""Checks. Each one takes a Snapshot and yields Findings, with no network access."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from datetime import datetime, timezone

from .models import Finding, Severity, Snapshot

Check = Callable[[Snapshot], Iterator[Finding]]
CHECKS: list[Check] = []

MIN_HSTS_AGE = 15_552_000  # 180 days
SESSION_COOKIE = re.compile(r"sess|sid|auth|token|jwt|login", re.I)


def check(func: Check) -> Check:
    CHECKS.append(func)
    return func


def run_checks(snapshot: Snapshot) -> list[Finding]:
    findings = [finding for func in CHECKS for finding in func(snapshot)]
    return sorted(findings, key=lambda f: (-f.severity, f.rule_id))


def parse_csp(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for chunk in policy.split(";"):
        tokens = chunk.split()
        if tokens:
            # Browsers ignore a repeated directive, so the first one wins.
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


@check
def transport(s: Snapshot) -> Iterator[Finding]:
    if not s.is_https:
        yield Finding(
            "TLS-001", "Page is served over plaintext HTTP", Severity.HIGH, s.url,
            "Serve all content over HTTPS and redirect HTTP permanently.", 319)
        return
    if s.http_final_url and not s.http_final_url.lower().startswith("https://"):
        yield Finding(
            "TLS-002", "HTTP is not redirected to HTTPS", Severity.MEDIUM, s.http_final_url,
            "Return a 301 or 308 from port 80 to the HTTPS origin.", 319)
    if s.tls is None:
        return
    if s.tls.error:
        yield Finding(
            "TLS-003", "TLS handshake or certificate validation failed", Severity.HIGH,
            s.tls.error, "Install a valid certificate chain that matches the hostname.", 295)
    if s.tls.not_after:
        days = (s.tls.not_after - datetime.now(timezone.utc)).days
        if days < 21:
            yield Finding(
                "TLS-004", "Certificate expires soon", Severity.MEDIUM, f"{days} days left",
                "Renew the certificate and automate renewal (ACME).", 298)


@check
def hsts(s: Snapshot) -> Iterator[Finding]:
    if not s.is_https:
        return
    values = s.get_all("Strict-Transport-Security")
    if not values:
        yield Finding(
            "HDR-001", "HSTS is not enabled", Severity.MEDIUM,
            "Strict-Transport-Security header missing",
            "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.", 319)
        return
    match = re.search(r'max-age\s*=\s*"?(\d+)', values[0], re.I)
    if not match or int(match.group(1)) < MIN_HSTS_AGE:
        yield Finding(
            "HDR-002", "HSTS max-age is too short", Severity.LOW, values[0],
            "Raise max-age to at least 180 days, ideally one year.", 319)


@check
def content_security_policy(s: Snapshot) -> Iterator[Finding]:
    policy = s.get("Content-Security-Policy")
    if policy is None:
        report_only = s.get("Content-Security-Policy-Report-Only")
        yield Finding(
            "CSP-001", "No enforced Content-Security-Policy", Severity.MEDIUM,
            "Only a report-only policy is set" if report_only else "Header missing",
            "Start with \"default-src 'self'; object-src 'none'; base-uri 'none'\".", 693)
        return

    directives = parse_csp(policy)
    scripts = directives.get("script-src", directives.get("default-src"))
    if scripts is None:
        yield Finding(
            "CSP-002", "CSP does not restrict scripts", Severity.MEDIUM, policy,
            "Define script-src, or default-src as a fallback.", 693)
    else:
        # A nonce, a hash or strict-dynamic makes browsers ignore 'unsafe-inline'.
        strict = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                     or t == "'strict-dynamic'" for t in scripts)
        if "'unsafe-inline'" in scripts and not strict:
            yield Finding(
                "CSP-003", "CSP allows inline scripts", Severity.MEDIUM,
                "script-src contains 'unsafe-inline'",
                "Move to nonces or hashes and drop 'unsafe-inline'.", 79)
        if "'unsafe-eval'" in scripts:
            yield Finding(
                "CSP-004", "CSP allows eval()", Severity.LOW,
                "script-src contains 'unsafe-eval'",
                "Remove code that depends on eval, then drop 'unsafe-eval'.", 95)
        broad = [t for t in scripts if t in ("*", "http:", "https:", "data:")]
        if broad and "'strict-dynamic'" not in scripts:
            yield Finding(
                "CSP-005", "CSP script sources are too broad", Severity.MEDIUM,
                "script-src contains " + ", ".join(broad),
                "List the exact origins that need to serve scripts.", 693)
    if "base-uri" not in directives:
        yield Finding(
            "CSP-006", "CSP does not set base-uri", Severity.LOW,
            "base-uri missing (default-src does not cover it)",
            "Add \"base-uri 'none'\" or \"base-uri 'self'\".", 693)


@check
def framing(s: Snapshot) -> Iterator[Finding]:
    csp = parse_csp(s.get("Content-Security-Policy") or "")
    xfo = (s.get("X-Frame-Options") or "").strip().upper()
    if "frame-ancestors" not in csp and xfo not in ("DENY", "SAMEORIGIN"):
        yield Finding(
            "HDR-003", "Page can be framed by other sites", Severity.MEDIUM,
            f"X-Frame-Options: {xfo}" if xfo else "No frame-ancestors or X-Frame-Options",
            "Add \"frame-ancestors 'none'\" to the CSP (or 'self').", 1021)


@check
def hardening_headers(s: Snapshot) -> Iterator[Finding]:
    if (s.get("X-Content-Type-Options") or "").strip().lower() != "nosniff":
        yield Finding(
            "HDR-004", "MIME sniffing is not disabled", Severity.LOW,
            "X-Content-Type-Options is not 'nosniff'",
            "Send 'X-Content-Type-Options: nosniff'.", 693)
    referrer = (s.get("Referrer-Policy") or "").lower()
    if "unsafe-url" in referrer:
        yield Finding(
            "HDR-005", "Referrer-Policy leaks full URLs", Severity.LOW, referrer,
            "Use 'strict-origin-when-cross-origin' or stricter.", 200)
    if s.get("Permissions-Policy") is None:
        yield Finding(
            "HDR-006", "No Permissions-Policy", Severity.INFO, "Header missing",
            "Disable unused browser features, e.g. 'camera=(), microphone=()'.")


@check
def cookies(s: Snapshot) -> Iterator[Finding]:
    for raw in s.get_all("Set-Cookie"):
        pair, *attributes = raw.split(";")
        name = pair.split("=", 1)[0].strip()
        flags = {}
        for attribute in attributes:
            key, _, value = attribute.partition("=")
            flags[key.strip().lower()] = value.strip().lower()

        sensitive = bool(SESSION_COOKIE.search(name))
        if "secure" not in flags:
            yield Finding(
                "CKE-001", f"Cookie '{name}' lacks Secure",
                Severity.MEDIUM if sensitive else Severity.LOW, f"Set-Cookie: {name}=...",
                "Add the Secure attribute.", 614)
        if sensitive and "httponly" not in flags:
            yield Finding(
                "CKE-002", f"Cookie '{name}' is readable from JavaScript", Severity.MEDIUM,
                f"Set-Cookie: {name}=...", "Add the HttpOnly attribute.", 1004)
        if "samesite" not in flags:
            yield Finding(
                "CKE-003", f"Cookie '{name}' has no explicit SameSite", Severity.LOW,
                f"Set-Cookie: {name}=...", "Set SameSite=Lax or SameSite=Strict.", 1275)


@check
def cors(s: Snapshot) -> Iterator[Finding]:
    origin = (s.get("Access-Control-Allow-Origin") or "").strip()
    credentials = (s.get("Access-Control-Allow-Credentials") or "").strip().lower()
    if origin == "null":
        yield Finding(
            "COR-001", "CORS trusts the 'null' origin", Severity.MEDIUM,
            "Access-Control-Allow-Origin: null",
            "Allow explicit origins. Sandboxed frames can send Origin: null.", 942)
    elif origin == "*" and credentials == "true":
        yield Finding(
            "COR-002", "CORS wildcard combined with credentials", Severity.LOW,
            "Browsers reject this pair, so the configuration is not what was intended",
            "Validate Origin against an allowlist and echo only trusted values.", 942)


@check
def disclosure(s: Snapshot) -> Iterator[Finding]:
    for header in ("Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"):
        value = s.get(header)
        if value and re.search(r"\d+\.\d+", value):
            yield Finding(
                "INF-001", f"{header} reveals a software version", Severity.LOW,
                f"{header}: {value}", f"Remove or shorten the {header} header.", 200)
    if s.has_security_txt is False:
        yield Finding(
            "INF-002", "No security.txt", Severity.INFO, "/.well-known/security.txt not found",
            "Publish a contact for vulnerability reports (RFC 9116).")
