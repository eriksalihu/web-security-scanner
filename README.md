# web-security-scanner

A small Python command-line tool that checks a web server's security headers, cookie flags, TLS setup and commonly exposed files, then gives it a grade with a fix for every problem.

![CI](https://github.com/eriksalihu/web-security-scanner/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

## Overview

Many web vulnerabilities start with configuration, not code: a missing Content-Security-Policy, a session cookie without `HttpOnly`, a certificate about to expire, or a `.git` folder left on the server. This tool checks those in a few seconds with ordinary GET requests. It does not send attack payloads, log in or crawl the site. It is meant for checking your own lab servers, projects and sites before someone else does.

## Features

- ✅ Security headers: Strict-Transport-Security, Content-Security-Policy (including `unsafe-inline`), clickjacking protection, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- ✅ Version numbers leaked in `Server` and `X-Powered-By`
- ✅ Cookie flags: `Secure`, `HttpOnly`, `SameSite`
- ✅ TLS: certificate trust and expiry, negotiated protocol version, HTTP to HTTPS redirect
- ✅ Exposed files: `/.git/HEAD`, `/.env`, `/server-status`, `/.DS_Store`, confirmed by their content, not only by a 200 status
- ✅ Score out of 100 and a letter grade; any high-severity finding caps the grade at C
- ✅ Text, JSON and Markdown reports, and `--fail-under` to fail a CI job
- ✅ Localhost only unless you pass `--allow-remote`
- ✅ Python standard library only: no third-party runtime dependencies
- ☐ Scan a list of URLs from a file
- ☐ Test which TLS versions and ciphers the server accepts, not only the one it negotiates
- ☐ Compare two reports to show what changed

## Architecture

```mermaid
flowchart LR
    cli["python -m webscan URL"] --> scope{"localhost, or --allow-remote?"}
    scope -- no --> stop["refuse, exit 2"]
    scope -- yes --> fetch["fetch.py: GET without following redirects, record TLS details"]
    fetch --> checks["checks.py: headers, cookies, TLS, redirect, exposed files"]
    checks --> grade["scanner.py: score and grade"]
    grade --> report["report.py: text, JSON or Markdown"]
```

## Quick start

Requires Python 3.11 or newer. Nothing to install for normal use.

```bash
git clone https://github.com/eriksalihu/web-security-scanner.git
cd web-security-scanner

# start a throwaway local server to scan
python -m http.server 8000 --bind 127.0.0.1 &
python -m webscan http://localhost:8000/
```

## Usage

```bash
python -m webscan http://localhost:8000/                       # text report
python -m webscan http://localhost:8000/ --format json         # for scripts
python -m webscan https://localhost:8443/ --format markdown -o report.md
python -m webscan https://my-own-site.example/ --allow-remote  # a site you own
python -m webscan http://localhost:8000/ --fail-under B        # exit 1 below grade B
```

Exit codes: `0` scan finished, `1` grade below `--fail-under`, `2` invalid arguments or target out of scope.

### Example output

Scanning Python's built-in web server, serving a folder that also contains a `.git/HEAD` file:

```text
Target: http://localhost:8000/
Status: 200
Grade:  F (score 39/100)

FAIL  [high] Exposed /.git/HEAD: Git metadata is downloadable, so the source code and its history can be rebuilt
      fix: Block /.git/HEAD in the web server configuration
FAIL  [medium] Content-Security-Policy: header missing
      fix: Add a Content-Security-Policy, starting from "default-src 'self'"
FAIL  [medium] Clickjacking protection: no frame-ancestors directive and no valid X-Frame-Options
      fix: Add "frame-ancestors 'none'" to the CSP, or send 'X-Frame-Options: DENY'
FAIL  [low] Permissions-Policy: header missing
      fix: Disable unused browser features, for example 'Permissions-Policy: camera=(), microphone=()'
FAIL  [low] Referrer-Policy: value is 'missing'
      fix: Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter
FAIL  [low] Server version disclosure: Server: SimpleHTTP/0.6 Python/3.13.18
      fix: Remove version numbers from Server and X-Powered-By headers
FAIL  [low] X-Content-Type-Options: value is 'missing'
      fix: Send 'X-Content-Type-Options: nosniff'
INFO  HTTPS: plain HTTP on localhost
      fix: Use HTTPS for anything that leaves your machine
PASS  Exposed /.env: not exposed (404)
PASS  Exposed /server-status: not exposed (404)
PASS  Exposed /.DS_Store: not exposed (404)

7 issue(s) found
```

The CI workflow runs the same scan on every push and adds the Markdown report to the job summary.

## How it works

| Check | Fails when | Severity |
|---|---|---|
| HTTPS | A non-local site is served over plain HTTP | high |
| Certificate | The certificate is not trusted, or expires within 30 days | high / medium |
| TLS version | TLS 1.0 or 1.1 is negotiated | high |
| HTTP redirect | `http://` on port 80 does not redirect to `https://` | medium |
| Strict-Transport-Security | Missing on HTTPS, or `max-age` under 180 days | medium / low |
| Content-Security-Policy | Missing, or scripts allow `'unsafe-inline'` or `'unsafe-eval'` | medium / low |
| Clickjacking | Neither `frame-ancestors` nor `X-Frame-Options: DENY/SAMEORIGIN` | medium |
| X-Content-Type-Options | Not `nosniff` | low |
| Referrer-Policy | Missing or `unsafe-url` | low |
| Permissions-Policy | Missing | low |
| Version disclosure | `Server` or `X-Powered-By` contains a version number | low |
| Cookies | Missing `Secure` (HTTPS only) or `HttpOnly` / missing `SameSite` | medium / low |
| Exposed files | The file returns 200 **and** its content matches (for example `.git/HEAD` starts with `ref: refs/`) | high to low |

The score starts at 100 and loses 25 points per high, 10 per medium and 4 per low finding. A to D need 90, 80, 70 and 60 points; any high finding caps the grade at C.

A few design choices:

- **Redirects are not followed**, so the report describes exactly the URL you gave, and an HTTPS redirect is checked on its own.
- **Untrusted certificates are reported, not fatal.** If verification fails, the error is recorded and the page is fetched again without verification, so a self-signed lab server still gets its headers checked.
- **Exposed files are confirmed by content**, because many sites answer every path with a 200 page.
- **No DNS-based scope check.** Only `localhost`, `*.localhost` and loopback addresses count as local; a public name that resolves to 127.0.0.1 still needs `--allow-remote`.

The tests run real requests against a local HTTP server and a local HTTPS server with a self-signed certificate made by `openssl` during the test.

## OWASP mapping

| Check | OWASP Top 10 (2025) |
|---|---|
| Headers, version disclosure, exposed files | A02 Security Misconfiguration |
| HTTPS, certificate, TLS version, HSTS | A04 Cryptographic Failures |
| Cookie flags | A07 Authentication Failures |

## Authorized use only

Only scan systems you own or have written permission to test. The exposed-file checks request paths that a site owner may treat as probing. The tool refuses non-local targets unless you pass `--allow-remote`, which is your confirmation that you are allowed to scan the target.

## Limitations

- It checks one URL per run. Other pages on the same site can send different headers.
- It reports the TLS version the server negotiates with Python, not every version the server accepts.
- A good grade means the basics are in place, not that the site is secure: the tool does not look for vulnerabilities in the application itself.
- The exposed-file list is short on purpose. It is not a directory brute-forcer.

## License

MIT
