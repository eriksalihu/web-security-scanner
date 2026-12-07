"""Run every check against one target and grade the result."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from webscan import checks
from webscan.checks import Finding
from webscan.fetch import Response, try_fetch, validate_target

PENALTY = {"high": 25, "medium": 10, "low": 4, "info": 0}
GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"))

Fetcher = Callable[[str], Response | None]


@dataclass
class ScanResult:
    target: str
    scanned_at: str
    status: int | None
    findings: list[Finding] = field(default_factory=list)

    @property
    def failed(self) -> list[Finding]:
        return [f for f in self.findings if not f.passed and f.severity != "info"]

    @property
    def score(self) -> int:
        return score_findings(self.findings)

    @property
    def grade(self) -> str:
        return grade_findings(self.findings)


def score_findings(findings: list[Finding]) -> int:
    """Start at 100 and subtract a penalty for every failed check."""
    return max(0, 100 - sum(PENALTY[f.severity] for f in findings if not f.passed))


def grade_findings(findings: list[Finding]) -> str:
    """Turn the score into a letter. Any high-severity finding caps the grade at C."""
    score = score_findings(findings)
    grade = next((letter for minimum, letter in GRADES if score >= minimum), "F")
    if any(f.severity == "high" and not f.passed for f in findings) and grade in {"A", "B"}:
        grade = "C"
    return grade


def _with_path(url: str, path: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def scan(
    url: str,
    allow_remote: bool = False,
    check_files: bool = True,
    timeout: float = 10.0,
    fetcher: Fetcher | None = None,
) -> ScanResult:
    """Scan one URL. ``fetcher`` can be replaced in tests."""
    target = validate_target(url, allow_remote)
    get = fetcher or (lambda u: try_fetch(u, timeout))
    result = ScanResult(target=target, scanned_at=datetime.now(UTC).isoformat(timespec="seconds"), status=None)

    response = get(target)
    if response is None:
        result.findings.append(
            Finding("REACH", "Target reachable", False, "info", f"could not connect to {target}", "Check the URL")
        )
        return result
    result.status = response.status

    for check in (
        checks.check_transport,
        checks.check_hsts,
        checks.check_csp,
        checks.check_clickjacking,
        checks.check_content_type_options,
        checks.check_referrer_policy,
        checks.check_permissions_policy,
        checks.check_version_disclosure,
        checks.check_cookies,
    ):
        result.findings.extend(check(response))

    parts = urlsplit(target)
    if parts.scheme == "https":
        if parts.port in (None, 443):
            host = parts.hostname or ""
            http_url = urlunsplit(("http", f"[{host}]" if ":" in host else host, "/", "", ""))
            result.findings.extend(checks.check_https_redirect(get(http_url)))
        else:
            result.findings.append(
                Finding("TLS-REDIRECT", "HTTP redirects to HTTPS", True, "info", "custom port, check skipped")
            )

    if check_files:
        for path in checks.EXPOSED_FILES:
            result.findings.extend(checks.check_exposed_file(path, get(_with_path(target, path))))
    return result
