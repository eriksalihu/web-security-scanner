# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting on this repository ("Security" tab, then "Report a vulnerability").

## Responsible use

This tool sends a handful of ordinary GET requests, but checking for exposed files is still probing. Only scan systems you own or have written permission to test. The tool refuses any host other than localhost unless you pass `--allow-remote`.
