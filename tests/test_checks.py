from datetime import UTC, datetime, timedelta

import pytest

from webscan import checks
from webscan.fetch import Response, TLSInfo

GOOD_HEADERS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
    ("Server", "nginx"),
]
NOW = datetime(2026, 12, 1, tzinfo=UTC)


def https(headers: list[tuple[str, str]], tls: TLSInfo | None = None) -> Response:
    tls = tls or TLSInfo(
        verified=True, version="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", not_after=NOW + timedelta(90)
    )
    return Response("https://site.example/", 200, headers, b"", tls)


def failed(findings: list[checks.Finding]) -> list[tuple[str, str]]:
    return [(f.check_id, f.severity) for f in findings if not f.passed]


def test_good_configuration_passes_every_header_check() -> None:
    response = https(GOOD_HEADERS)
    for check in (
        checks.check_hsts,
        checks.check_csp,
        checks.check_clickjacking,
        checks.check_content_type_options,
        checks.check_referrer_policy,
        checks.check_permissions_policy,
        checks.check_version_disclosure,
    ):
        assert failed(check(response)) == [], check.__name__


def test_missing_headers_fail_with_expected_severity() -> None:
    response = https([])
    assert failed(checks.check_hsts(response)) == [("HDR-HSTS", "medium")]
    assert failed(checks.check_csp(response)) == [("HDR-CSP", "medium")]
    assert failed(checks.check_clickjacking(response)) == [("HDR-FRAME", "medium")]
    assert failed(checks.check_content_type_options(response)) == [("HDR-XCTO", "low")]
    assert failed(checks.check_referrer_policy(response)) == [("HDR-REFERRER", "low")]
    assert failed(checks.check_permissions_policy(response)) == [("HDR-PERMISSIONS", "low")]


def test_hsts_ignored_on_plain_http_and_short_max_age_flagged() -> None:
    assert checks.check_hsts(Response("http://localhost/", 200, [])) == []
    short = https([("Strict-Transport-Security", "max-age=3600")])
    assert failed(checks.check_hsts(short)) == [("HDR-HSTS", "low")]


@pytest.mark.parametrize("policy", ["default-src 'self' 'unsafe-inline'", "script-src 'self' 'unsafe-eval'"])
def test_weak_csp_is_flagged(policy: str) -> None:
    assert failed(checks.check_csp(https([("Content-Security-Policy", policy)]))) == [("HDR-CSP", "low")]


def test_x_frame_options_alone_is_accepted() -> None:
    assert failed(checks.check_clickjacking(https([("X-Frame-Options", "sameorigin")]))) == []
    assert failed(checks.check_clickjacking(https([("X-Frame-Options", "ALLOW-FROM x")]))) == [("HDR-FRAME", "medium")]


def test_version_disclosure() -> None:
    leaky = https([("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "PHP/8.1.2")])
    [finding] = checks.check_version_disclosure(leaky)
    assert not finding.passed
    assert "Apache/2.4.41" in finding.detail and "PHP/8.1.2" in finding.detail


def test_cookie_flags() -> None:
    response = https(
        [
            ("Set-Cookie", "session=abc; Path=/"),
            ("Set-Cookie", "prefs=dark; Path=/; Secure; HttpOnly; SameSite=Lax"),
            ("Set-Cookie", "track=1; Secure; HttpOnly"),
        ]
    )
    results = {f.title: f for f in checks.check_cookies(response)}
    assert results["Cookie 'session'"].severity == "medium"
    assert "Secure, HttpOnly, SameSite" in results["Cookie 'session'"].detail
    assert results["Cookie 'prefs'"].passed
    assert results["Cookie 'track'"].severity == "low"


def test_secure_flag_not_required_on_plain_http() -> None:
    response = Response("http://localhost/", 200, [("Set-Cookie", "a=1; HttpOnly; SameSite=Strict")])
    assert all(f.passed for f in checks.check_cookies(response))


def test_transport_plain_http() -> None:
    assert failed(checks.check_transport(Response("http://site.example/", 200))) == [("TLS", "high")]
    [local] = checks.check_transport(Response("http://localhost:8000/", 200))
    assert local.severity == "info"


def test_transport_certificate_problems() -> None:
    untrusted = https([], TLSInfo(verified=False, version="TLSv1.3", error="self-signed certificate"))
    assert ("TLS-CERT", "high") in failed(checks.check_transport(untrusted, NOW))
    expiring = https([], TLSInfo(verified=True, version="TLSv1.2", not_after=NOW + timedelta(days=10)))
    assert failed(checks.check_transport(expiring, NOW)) == [("TLS-CERT", "medium")]
    old = https([], TLSInfo(verified=True, version="TLSv1.1", not_after=NOW + timedelta(days=200)))
    assert failed(checks.check_transport(old, NOW)) == [("TLS-VERSION", "high")]


def test_https_redirect() -> None:
    good = Response("http://site.example/", 301, [("Location", "https://site.example/")])
    assert failed(checks.check_https_redirect(good)) == []
    bad = Response("http://site.example/", 200)
    assert failed(checks.check_https_redirect(bad)) == [("TLS-REDIRECT", "medium")]
    assert failed(checks.check_https_redirect(None)) == []


@pytest.mark.parametrize(
    ("path", "body", "exposed"),
    [
        ("/.git/HEAD", b"ref: refs/heads/main\n", True),
        ("/.git/HEAD", b"<html>Welcome</html>", False),
        ("/.env", b"DB_PASSWORD=example\nDEBUG=true\n", True),
        ("/.env", b"<html><body>DB=1</body></html>", False),
        ("/server-status", b"<h1>Apache Server Status for localhost</h1>", True),
        ("/.DS_Store", b"\x00\x00\x00\x01Bud1\x00\x00", True),
        ("/.DS_Store", b"not found", False),
    ],
)
def test_exposed_files_need_matching_content(path: str, body: bytes, exposed: bool) -> None:
    assert checks.looks_exposed(path, Response(f"http://localhost{path}", 200, [], body)) is exposed


def test_exposed_file_requires_status_200() -> None:
    response = Response("http://localhost/.git/HEAD", 403, [], b"ref: refs/heads/main\n")
    assert checks.check_exposed_file("/.git/HEAD", response)[0].passed
