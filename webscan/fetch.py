"""Fetching pages and TLS details, with a scope guard that keeps scans on hosts you own."""

from __future__ import annotations

import http.client
import ipaddress
import logging
import ssl
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

USER_AGENT = "web-security-scanner/0.1 (+passive configuration check)"
MAX_BODY_BYTES = 64 * 1024


class ScopeError(Exception):
    """Raised when a target is outside the allowed scope."""


@dataclass(frozen=True)
class TLSInfo:
    """What the TLS handshake told us about the server."""

    verified: bool
    version: str | None = None
    cipher: str | None = None
    not_after: datetime | None = None
    error: str | None = None

    def days_left(self, now: datetime | None = None) -> int | None:
        if self.not_after is None:
            return None
        return (self.not_after - (now or datetime.now(UTC))).days


@dataclass(frozen=True)
class Response:
    """An HTTP response reduced to what the checks need."""

    url: str
    status: int
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""
    tls: TLSInfo | None = None

    def header(self, name: str) -> str | None:
        """Return the first value of a header, case-insensitively."""
        for key, value in self.headers:
            if key.lower() == name.lower():
                return value
        return None

    def header_all(self, name: str) -> list[str]:
        """Return every value of a header that may repeat, such as Set-Cookie."""
        return [value for key, value in self.headers if key.lower() == name.lower()]


def is_local_host(host: str) -> bool:
    """True for ``localhost``, ``*.localhost`` and loopback IP addresses.

    Names are not resolved through DNS, so a public name that points at
    127.0.0.1 still counts as remote.
    """
    host = host.strip("[]").lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_target(url: str, allow_remote: bool = False) -> str:
    """Check that ``url`` is an http(s) URL in scope and return it normalised."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(f"not an http(s) URL: {url!r}")
    if not allow_remote and not is_local_host(parts.hostname):
        raise ScopeError(
            f"{parts.hostname} is not localhost. Scan only systems you own or are authorised to test, "
            "and pass --allow-remote to confirm."
        )
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{parts.scheme}://{parts.netloc}{path}{query}"


def _parse_not_after(cert: dict) -> datetime | None:
    value = cert.get("notAfter")
    if not value:
        return None
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=UTC)


def _request(url: str, timeout: float, context: ssl.SSLContext | None) -> tuple[Response, TLSInfo | None]:
    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parts.hostname, parts.port, timeout=timeout, context=context
        )
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        tls = None
        sock = conn.sock  # read TLS details now: the socket is closed once the body is read
        if isinstance(sock, ssl.SSLSocket):
            cipher = sock.cipher()
            verified = context is not None and context.verify_mode == ssl.CERT_REQUIRED
            tls = TLSInfo(
                verified=verified,
                version=sock.version(),
                cipher=cipher[0] if cipher else None,
                not_after=_parse_not_after(sock.getpeercert() or {}) if verified else None,
            )
        resp = conn.getresponse()
        body = resp.read(MAX_BODY_BYTES)
        return Response(url=url, status=resp.status, headers=list(resp.getheaders()), body=body, tls=tls), tls
    finally:
        conn.close()


def fetch(url: str, timeout: float = 10.0) -> Response:
    """GET ``url`` without following redirects.

    For HTTPS the certificate is verified first. If verification fails, the
    error is recorded and the page is fetched again without verification, so
    the header checks can still run (useful for a self-signed lab server).
    """
    if urlsplit(url).scheme != "https":
        return _request(url, timeout, None)[0]
    try:
        return _request(url, timeout, ssl.create_default_context())[0]
    except ssl.SSLCertVerificationError as exc:
        logger.warning("certificate verification failed for %s: %s", url, exc.verify_message)
        insecure = ssl.create_default_context()
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE  # used only to read headers after recording the failure
        response, tls = _request(url, timeout, insecure)
        failed = TLSInfo(
            verified=False,
            version=tls.version if tls else None,
            cipher=tls.cipher if tls else None,
            error=exc.verify_message or str(exc),
        )
        return Response(
            url=response.url, status=response.status, headers=response.headers, body=response.body, tls=failed
        )


def try_fetch(url: str, timeout: float = 10.0) -> Response | None:
    """Like :func:`fetch`, but return ``None`` when the server cannot be reached."""
    try:
        return fetch(url, timeout)
    except (OSError, http.client.HTTPException) as exc:
        logger.info("could not fetch %s: %s", url, exc)
        return None
