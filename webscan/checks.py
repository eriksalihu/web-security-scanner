"""The individual checks. Each one takes fetched data and returns findings."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

from webscan.fetch import Response, is_local_host

SEVERITIES = ("high", "medium", "low", "info")
HSTS_MIN_SECONDS = 15_552_000  # 180 days
CERT_WARN_DAYS = 30


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    passed: bool
    severity: str
    detail: str
    recommendation: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _ok(check_id: str, title: str, detail: str) -> Finding:
    return Finding(check_id, title, True, "info", detail)


def _fail(check_id: str, title: str, severity: str, detail: str, recommendation: str) -> Finding:
    return Finding(check_id, title, False, severity, detail, recommendation)


def _is_https(response: Response) -> bool:
    return urlsplit(response.url).scheme == "https"


def check_hsts(response: Response) -> list[Finding]:
    title = "Strict-Transport-Security"
    if not _is_https(response):
        return []
    value = response.header("Strict-Transport-Security")
    if value is None:
        return [
            _fail(
                "HDR-HSTS",
                title,
                "medium",
                "header missing",
                f"Send 'Strict-Transport-Security: max-age={HSTS_MIN_SECONDS}; includeSubDomains'",
            )
        ]
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    max_age = int(match.group(1)) if match else 0
    if max_age < HSTS_MIN_SECONDS:
        return [
            _fail(
                "HDR-HSTS",
                title,
                "low",
                f"max-age={max_age} is shorter than 180 days",
                f"Raise max-age to at least {HSTS_MIN_SECONDS}",
            )
        ]
    return [_ok("HDR-HSTS", title, value)]


def _csp_directives(value: str) -> dict[str, str]:
    directives = {}
    for part in value.split(";"):
        bits = part.strip().split(None, 1)
        if bits:
            directives[bits[0].lower()] = bits[1] if len(bits) > 1 else ""
    return directives


def check_csp(response: Response) -> list[Finding]:
    title = "Content-Security-Policy"
    value = response.header("Content-Security-Policy")
    if value is None:
        return [
            _fail(
                "HDR-CSP",
                title,
                "medium",
                "header missing",
                "Add a Content-Security-Policy, starting from \"default-src 'self'\"",
            )
        ]
    directives = _csp_directives(value)
    scripts = directives.get("script-src", directives.get("default-src", ""))
    if "'unsafe-inline'" in scripts or "'unsafe-eval'" in scripts:
        return [
            _fail(
                "HDR-CSP",
                title,
                "low",
                "scripts allow 'unsafe-inline' or 'unsafe-eval'",
                "Remove 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes for inline scripts",
            )
        ]
    return [_ok("HDR-CSP", title, value)]


def check_content_type_options(response: Response) -> list[Finding]:
    title = "X-Content-Type-Options"
    value = response.header("X-Content-Type-Options")
    if (value or "").strip().lower() != "nosniff":
        return [
            _fail(
                "HDR-XCTO", title, "low", f"value is {value or 'missing'!r}", "Send 'X-Content-Type-Options: nosniff'"
            )
        ]
    return [_ok("HDR-XCTO", title, value or "")]


def check_clickjacking(response: Response) -> list[Finding]:
    title = "Clickjacking protection"
    xfo = (response.header("X-Frame-Options") or "").strip().upper()
    csp = _csp_directives(response.header("Content-Security-Policy") or "")
    if "frame-ancestors" in csp:
        return [_ok("HDR-FRAME", title, f"CSP frame-ancestors {csp['frame-ancestors']}")]
    if xfo in {"DENY", "SAMEORIGIN"}:
        return [_ok("HDR-FRAME", title, f"X-Frame-Options {xfo}")]
    return [
        _fail(
            "HDR-FRAME",
            title,
            "medium",
            "no frame-ancestors directive and no valid X-Frame-Options",
            "Add \"frame-ancestors 'none'\" to the CSP, or send 'X-Frame-Options: DENY'",
        )
    ]


def check_referrer_policy(response: Response) -> list[Finding]:
    title = "Referrer-Policy"
    value = (response.header("Referrer-Policy") or "").strip().lower()
    if not value or value in {"unsafe-url", "no-referrer-when-downgrade"}:
        return [
            _fail(
                "HDR-REFERRER",
                title,
                "low",
                f"value is {value or 'missing'!r}",
                "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter",
            )
        ]
    return [_ok("HDR-REFERRER", title, value)]


def check_permissions_policy(response: Response) -> list[Finding]:
    title = "Permissions-Policy"
    value = response.header("Permissions-Policy")
    if not value:
        return [
            _fail(
                "HDR-PERMISSIONS",
                title,
                "low",
                "header missing",
                "Disable unused browser features, for example 'Permissions-Policy: camera=(), microphone=()'",
            )
        ]
    return [_ok("HDR-PERMISSIONS", title, value)]


def check_version_disclosure(response: Response) -> list[Finding]:
    title = "Server version disclosure"
    leaks = []
    for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
        value = response.header(name)
        if value and re.search(r"\d", value):
            leaks.append(f"{name}: {value}")
    if leaks:
        return [
            _fail(
                "HDR-VERSION",
                title,
                "low",
                "; ".join(leaks),
                "Remove version numbers from Server and X-Powered-By headers",
            )
        ]
    return [_ok("HDR-VERSION", title, "no version numbers in Server or X-Powered-By")]


def check_cookies(response: Response) -> list[Finding]:
    findings = []
    https = _is_https(response)
    for raw in response.header_all("Set-Cookie"):
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:  # noqa: BLE001 - a malformed cookie is reported, not fatal
            findings.append(_fail("COOKIE", "Cookie flags", "low", f"could not parse: {raw[:60]}", "Fix the cookie"))
            continue
        lowered = raw.lower()
        for name in cookie:
            missing = []
            if https and "secure" not in [p.strip() for p in lowered.split(";")]:
                missing.append("Secure")
            if "httponly" not in lowered:
                missing.append("HttpOnly")
            if "samesite=" not in lowered:
                missing.append("SameSite")
            title = f"Cookie '{name}'"
            if missing:
                severity = "medium" if "Secure" in missing or "HttpOnly" in missing else "low"
                findings.append(
                    _fail(
                        "COOKIE",
                        title,
                        severity,
                        "missing " + ", ".join(missing),
                        "Set Secure, HttpOnly and SameSite=Lax (or Strict) on the cookie",
                    )
                )
            else:
                findings.append(_ok("COOKIE", title, "Secure, HttpOnly and SameSite are set"))
    return findings


def check_transport(response: Response, now: datetime | None = None) -> list[Finding]:
    host = urlsplit(response.url).hostname or ""
    if not _is_https(response):
        if is_local_host(host):
            return [
                Finding(
                    "TLS",
                    "HTTPS",
                    False,
                    "info",
                    "plain HTTP on localhost",
                    "Use HTTPS for anything that leaves your machine",
                )
            ]
        return [_fail("TLS", "HTTPS", "high", "the site is served over plain HTTP", "Serve the site over HTTPS")]
    tls = response.tls
    if tls is None:
        return []
    findings = []
    if not tls.verified:
        findings.append(
            _fail(
                "TLS-CERT",
                "Certificate",
                "high",
                f"certificate not trusted: {tls.error}",
                "Use a certificate from a trusted CA (for example Let's Encrypt)",
            )
        )
    else:
        days = tls.days_left(now)
        if days is not None and days < CERT_WARN_DAYS:
            findings.append(
                _fail(
                    "TLS-CERT",
                    "Certificate",
                    "medium",
                    f"expires in {days} days",
                    "Renew the certificate and automate renewal",
                )
            )
        else:
            findings.append(_ok("TLS-CERT", "Certificate", f"trusted, expires in {days} days"))
    if tls.version in {"TLSv1", "TLSv1.1", "SSLv3"}:
        findings.append(
            _fail(
                "TLS-VERSION",
                "TLS version",
                "high",
                f"negotiated {tls.version}",
                "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only",
            )
        )
    elif tls.version:
        findings.append(_ok("TLS-VERSION", "TLS version", f"negotiated {tls.version} ({tls.cipher})"))
    return findings


def check_https_redirect(http_response: Response | None) -> list[Finding]:
    title = "HTTP redirects to HTTPS"
    if http_response is None:
        return [Finding("TLS-REDIRECT", title, True, "info", "port 80 not reachable, nothing to redirect")]
    location = http_response.header("Location") or ""
    if http_response.status in {301, 302, 307, 308} and location.lower().startswith("https://"):
        return [_ok("TLS-REDIRECT", title, f"{http_response.status} to {location}")]
    return [
        _fail(
            "TLS-REDIRECT",
            title,
            "medium",
            f"HTTP answered {http_response.status} without an HTTPS redirect",
            "Redirect every HTTP request to HTTPS with a 301 or 308",
        )
    ]


EXPOSED_FILES: dict[str, tuple[str, str]] = {
    "/.git/HEAD": ("high", "Git metadata is downloadable, so the source code and its history can be rebuilt"),
    "/.env": ("high", "an environment file is public and may contain passwords or API keys"),
    "/server-status": ("medium", "the Apache status page shows client IPs and requested URLs"),
    "/.DS_Store": ("low", "a macOS folder index lists file names in the directory"),
}


def looks_exposed(path: str, response: Response) -> bool:
    """Check the content, not only the status code, to avoid false positives from catch-all 200 pages."""
    if response.status != 200:
        return False
    body = response.body
    if path == "/.git/HEAD":
        return body.startswith(b"ref: refs/") or bool(re.fullmatch(rb"[0-9a-f]{40}\s*", body))
    if path == "/.env":
        return bool(re.search(rb"(?m)^[A-Z][A-Z0-9_]*=", body)) and b"<html" not in body.lower()
    if path == "/server-status":
        return b"Apache Server Status" in body
    if path == "/.DS_Store":
        return body[4:8] == b"Bud1"
    return False


def check_exposed_file(path: str, response: Response | None) -> list[Finding]:
    severity, why = EXPOSED_FILES[path]
    title = f"Exposed {path}"
    if response is not None and looks_exposed(path, response):
        return [_fail("EXPOSED", title, severity, why, f"Block {path} in the web server configuration")]
    status = response.status if response is not None else "no response"
    return [_ok("EXPOSED", title, f"not exposed ({status})")]
