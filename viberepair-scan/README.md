# VibeRepair-Scan

An **authorization-gated, read-only** web vulnerability scanner for small
"vibe-coded" web apps. It takes a URL and an explicit authorization
confirmation, runs automated checks, and produces a plain-English report rating
each finding Critical / High / Medium / Low / Info with a concrete fix.

> **This is an authorized-testing tool.** Scan only systems you own or have
> written permission to test. The scanner records your authorization
> attestation and logs every request it makes so you have an audit trail.

## Status

| Stage | Scope | State |
|-------|-------|-------|
| 1 | Scaffolding + authorization gate + scope lock + audit log | ✅ done |
| 2 | Passive/read-only checks: **#1 secrets & sensitive files, #2 admin/debug paths, #10 security headers/misconfig** | ✅ done |
| 3 | Active/business-logic checks: IDOR, price/quantity tampering, auth/session, privilege escalation, XSS canaries, chatbot prompt injection, file upload, dev-subdomains | ⏳ planned (registered as placeholders) |

See [`RESEARCH.md`](RESEARCH.md) for the evaluation of existing tools (Nuclei,
ZAP, gitleaks/trufflehog, testssl.sh, Nikto) and the per-check build-vs-borrow
decision.

## Safety model (built in, not optional)

- **Authorization gate** — no request is sent until the operator confirms
  ownership/authorization with the exact attestation statement; the confirmation
  + timestamp are stored (`authorizations` table).
- **Scope lock** — a scan is locked to the target `host:port`. Every outbound
  request is validated; off-scope URLs (subdomains, CDNs, redirects to other
  hosts) are **refused and logged**, never sent.
- **Read-only by default** — v1 issues only GET/HEAD. Any future state-changing
  check refuses to run unless the operator sets `accept_destructive_risk` for
  the run (and supplies a sandbox/test account).
- **No secret use** — matched secrets are never used, redeemed, or verified.
  Evidence is masked to first/last 4 characters.
- **Rate limited** — conservative defaults (1 req/s, max 2 concurrent, hard
  ceiling of 400 requests/scan) so a scan doesn't look like or cause a DoS.
- **Audit log** — every request (method, URL, status, in/out of scope) is
  recorded and downloadable.

## Install & run

```bash
cd viberepair-scan
pip install -r requirements.txt
python run.py            # http://127.0.0.1:8080
```

Open the UI, paste a URL, tick the authorization box, choose checks, and watch
results stream in. Export the HTML or Markdown report, or download the audit log.

## Try it against the bundled test target

A deliberately-vulnerable loopback app is included so you can see every passive
check fire without touching anyone else's site:

```bash
# terminal 1 — the vulnerable test target (loopback only)
cd viberepair-scan
python -m uvicorn testtarget.vulnerable_app:app --port 8099

# terminal 2 — the scanner UI
python run.py
# then scan http://127.0.0.1:8099
```

## Architecture

```
app/
  authorization.py   # auth gate + scope lock (safety spine)
  http_client.py     # rate-limited, scope-enforcing, logging client
  scanner.py         # orchestrator + destructive-risk gate
  checks/            # one module per check (pluggable registry)
    secrets_exposure.py   # #1
    admin_paths.py        # #2
    security_headers.py   # #10
  reporting.py       # Markdown + professional HTML report
  db.py              # SQLite: scans, authorizations, findings, request_log
  main.py            # FastAPI + local UI
patterns/            # editable detection content (regex rules, path lists)
testtarget/          # deliberately-vulnerable loopback app for E2E testing
tests/               # unit + end-to-end tests
```

Adding a check = drop a module in `app/checks/` that yields `Finding`s and
calls `register(...)`.

## Tests

```bash
cd viberepair-scan
python -m pytest -q
```
