import json
from pathlib import Path

import pytest

from tests.conftest import LabServer
from webscan.__main__ import main

HARDENED = [
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
    ("Set-Cookie", "session=x; HttpOnly; SameSite=Strict"),
]


def test_insecure_lab_server(lab: LabServer, capsys: pytest.CaptureFixture[str]) -> None:
    lab.routes["/"] = (200, [("X-Powered-By", "PHP/8.1.2"), ("Set-Cookie", "session=abc")], b"<h1>hi</h1>")
    lab.routes["/.git/HEAD"] = (200, [], b"ref: refs/heads/main\n")
    assert main([lab.url + "/", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    failed = {f["title"] for f in report["findings"] if not f["passed"] and f["severity"] != "info"}
    assert {"Content-Security-Policy", "Exposed /.git/HEAD", "Server version disclosure", "Cookie 'session'"} <= failed
    assert report["grade"] == "F"
    assert set(lab.requests) == {"/", "/.git/HEAD", "/.env", "/server-status", "/.DS_Store"}


def test_hardened_lab_server(lab: LabServer, capsys: pytest.CaptureFixture[str]) -> None:
    lab.routes["/"] = (200, HARDENED, b"ok")
    assert main([lab.url + "/", "--fail-under", "A"]) == 0
    out = capsys.readouterr().out
    assert "Grade:  A (score 100/100)" in out
    assert "0 issue(s) found" in out


def test_fail_under_returns_1(lab: LabServer) -> None:
    lab.routes["/"] = (200, [], b"ok")
    assert main([lab.url + "/", "--fail-under", "B", "--no-files"]) == 1
    assert lab.requests == ["/"]


def test_markdown_report_to_file(lab: LabServer, tmp_path: Path) -> None:
    lab.routes["/"] = (200, [], b"ok")
    out = tmp_path / "report.md"
    assert main([lab.url + "/", "--format", "markdown", "-o", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    assert text.startswith("# Security header report:")
    assert "| FAIL | medium | Content-Security-Policy |" in text


def test_remote_target_refused_without_flag(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["https://example.com/"]) == 2
    assert "--allow-remote" in capsys.readouterr().err


def test_unreachable_target_reports_instead_of_crashing(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["http://127.0.0.1:9/", "--timeout", "1", "--no-files"]) == 0
    assert "could not connect" in capsys.readouterr().out


def test_invalid_timeout(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["http://localhost/", "--timeout", "0"]) == 2


def test_self_signed_https_lab(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A local HTTPS server with a self-signed certificate: TLS details are read, the certificate is not trusted."""
    import shutil
    import ssl
    import subprocess  # nosec B404
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("openssl not installed")
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(  # noqa: S603  # nosec B603 - fixed arguments, test only
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        port = httpd.server_address[1]
        assert main([f"https://localhost:{port}/", "--format", "json", "--no-files"]) == 0
    finally:
        httpd.shutdown()
        httpd.server_close()
    report = json.loads(capsys.readouterr().out)
    by_id = {f["check_id"]: f for f in report["findings"]}
    assert by_id["TLS-CERT"]["passed"] is False and by_id["TLS-CERT"]["severity"] == "high"
    assert by_id["TLS-VERSION"]["passed"] is True
    assert by_id["HDR-XCTO"]["passed"] is True
    assert by_id["HDR-HSTS"]["passed"] is False
