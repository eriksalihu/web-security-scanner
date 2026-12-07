import pytest

from webscan.checks import Finding
from webscan.fetch import Response, ScopeError, is_local_host, validate_target
from webscan.scanner import grade_findings, scan, score_findings


def finding(severity: str, passed: bool = False) -> Finding:
    return Finding("X", "x", passed, severity, "")


@pytest.mark.parametrize(
    ("host", "local"),
    [
        ("localhost", True),
        ("app.localhost", True),
        ("127.0.0.1", True),
        ("127.5.5.5", True),
        ("::1", True),
        ("[::1]", True),
        ("example.com", False),
        ("10.0.0.5", False),
        ("localhost.example.com", False),
    ],
)
def test_is_local_host(host: str, local: bool) -> None:
    assert is_local_host(host) is local


def test_remote_targets_need_explicit_permission() -> None:
    with pytest.raises(ScopeError, match="--allow-remote"):
        validate_target("https://example.com/")
    assert validate_target("https://example.com", allow_remote=True) == "https://example.com/"


@pytest.mark.parametrize("url", ["ftp://localhost/", "localhost:8000", "file:///etc/passwd", "http:///nohost"])
def test_invalid_urls_are_rejected(url: str) -> None:
    with pytest.raises(ValueError):
        validate_target(url)


def test_scoring_and_grade_cap() -> None:
    assert score_findings([finding("low", passed=True)]) == 100
    assert score_findings([finding("medium"), finding("low")]) == 86
    assert grade_findings([finding("low")]) == "A"
    assert grade_findings([finding("high")]) == "C"  # 75 points, capped at C anyway
    assert grade_findings([finding("medium"), finding("medium"), finding("medium")]) == "C"
    assert grade_findings([finding("high")] * 5) == "F"
    assert score_findings([finding("high")] * 5) == 0


def test_scan_with_fake_fetcher_checks_redirect_and_files() -> None:
    seen: list[str] = []

    def fake(url: str) -> Response | None:
        seen.append(url)
        if url == "http://site.example/":
            return Response(url, 301, [("Location", "https://site.example/")])
        if url.endswith("/.git/HEAD"):
            return Response(url, 200, [], b"ref: refs/heads/main\n")
        if url == "https://site.example/":
            return Response(url, 200, [])
        return Response(url, 404)

    result = scan("https://site.example/", allow_remote=True, fetcher=fake)
    assert "http://site.example/" in seen
    assert any(f.title == "Exposed /.git/HEAD" and not f.passed for f in result.findings)
    assert result.grade == "F"


def test_scan_skips_redirect_check_on_custom_port() -> None:
    seen: list[str] = []

    def fake(url: str) -> Response | None:
        seen.append(url)
        return Response(url, 404)

    scan("https://localhost:8443/", check_files=False, fetcher=fake)
    assert seen == ["https://localhost:8443/"]


def test_unreachable_target() -> None:
    result = scan("http://localhost:9/", fetcher=lambda url: None)
    assert result.status is None
    assert result.findings[0].check_id == "REACH"
