# Site Scan

A home-lab security scanner: nmap, ffuf, nikto, Nuclei, Subfinder, SQLMap,
Dalfox and a JWT check, run against a target the operator owns or is
authorized to test. Headless (Katana) crawling for JS-rendered sites,
API/XHR body testing, a passive exposed-secrets grep, and a security
headers/TLS check are built in.

Two consent gates: a base "owner authorised" box, and a separate "active
testing" box that unlocks SQLMap/Dalfox/JWT/API-body testing. The secrets
scan and the headers/TLS check are passive and run either way.

## Layout

- `labscan.sh` — runs on the Kali scan box; the actual scan logic.
- `dispatch.py` — runs on the Jarvis control VM; dispatches jobs and
  collects their output.
- `parser.py` — runs on the Jarvis control VM; turns raw scanner output
  into triaged findings.

See `docs/SiteScan_report.md` for the write-up on the newest additions
(Katana, API testing, secrets scan), with real measured test numbers.
