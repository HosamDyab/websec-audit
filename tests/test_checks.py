from datetime import datetime, timedelta, timezone

import pytest

from websec_audit.checks import parse_csp, run_checks
from websec_audit.models import Severity, Snapshot, TLSInfo

HARDENED = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
    ("Set-Cookie", "session=abc; Secure; HttpOnly; SameSite=Lax"),
    ("Server", "nginx"),
]


def ids(headers, url="https://example.test/", **kwargs):
    return {f.rule_id for f in run_checks(Snapshot(url=url, status=200, headers=headers, **kwargs))}


def with_header(name, value):
    return [(k, v) for k, v in HARDENED if k != name] + [(name, value)]


def test_hardened_site_is_clean():
    assert ids(HARDENED, has_security_txt=True) == set()


def test_bare_site_reports_every_missing_header():
    assert ids([]) == {"HDR-001", "HDR-003", "HDR-004", "HDR-006", "CSP-001"}


def test_header_names_are_case_insensitive():
    assert ids([(k.lower(), v) for k, v in HARDENED]) == set()


@pytest.mark.parametrize("policy, expected", [
    ("script-src 'self' 'unsafe-inline'", "CSP-003"),
    ("script-src 'self' 'unsafe-eval'", "CSP-004"),
    ("script-src https:", "CSP-005"),
    ("img-src 'self'", "CSP-002"),
    ("default-src *", "CSP-005"),
])
def test_weak_csp(policy, expected):
    assert expected in ids(with_header("Content-Security-Policy", policy))


def test_nonce_neutralises_unsafe_inline():
    found = ids(with_header("Content-Security-Policy", "script-src 'nonce-r4nd0m' 'unsafe-inline'"))
    assert "CSP-003" not in found


def test_duplicate_csp_directive_uses_the_first():
    assert parse_csp("script-src 'self'; script-src *")["script-src"] == ["'self'"]


def test_short_hsts():
    assert "HDR-002" in ids(with_header("Strict-Transport-Security", "max-age=300"))


def test_frame_options_is_accepted_without_csp():
    found = ids([("X-Frame-Options", "sameorigin")])
    assert "HDR-003" not in found


def test_session_cookie_is_rated_higher_than_a_preference_cookie():
    snapshot = Snapshot("https://example.test/", 200,
                        [("Set-Cookie", "sessionid=1"), ("Set-Cookie", "theme=dark")])
    rated = {f.title: f.severity for f in run_checks(snapshot) if f.rule_id == "CKE-001"}
    assert rated["Cookie 'sessionid' lacks Secure"] == Severity.MEDIUM
    assert rated["Cookie 'theme' lacks Secure"] == Severity.LOW


def test_cookie_values_never_reach_the_report():
    snapshot = Snapshot("https://example.test/", 200, [("Set-Cookie", "token=s3cr3t-value")])
    assert all("s3cr3t-value" not in f.evidence for f in run_checks(snapshot))


@pytest.mark.parametrize("headers, expected", [
    ([("Access-Control-Allow-Origin", "null")], "COR-001"),
    ([("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")], "COR-002"),
])
def test_cors(headers, expected):
    assert expected in ids(headers)


def test_version_disclosure_needs_a_version():
    assert "INF-001" in ids(with_header("Server", "Apache/2.4.41 (Ubuntu)"))
    assert "INF-001" not in ids(HARDENED)


def test_plain_http():
    found = ids(HARDENED, url="http://example.test/")
    assert "TLS-001" in found and "HDR-001" not in found


def test_missing_redirect_and_expiring_certificate():
    tls = TLSInfo("TLSv1.3", "X", datetime.now(timezone.utc) + timedelta(days=5))
    found = ids(HARDENED, tls=tls, http_final_url="http://example.test/")
    assert {"TLS-002", "TLS-004"} <= found


def test_findings_are_sorted_by_severity():
    severities = [f.severity for f in run_checks(Snapshot("http://example.test/", 200, []))]
    assert severities == sorted(severities, reverse=True)
