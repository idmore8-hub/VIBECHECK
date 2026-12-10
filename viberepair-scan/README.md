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
| 3 | Active checks: **#3 IDOR, #4 price/quantity tampering, #5 auth/session, #6 privilege escalation, #7 XSS canaries, #8 chatbot prompt injection, #9 file upload, #11 dev-subdomains** + optional Nuclei/testssl.sh enrichment | ✅ done |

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
- **Read-only by default** — the HTTP client issues only GET/HEAD unless the
  operator accepts active-testing risk (`accept_destructive_risk`), which is the
  single switch that both runs the stage-3 checks and permits
  POST/PUT/PATCH/DELETE. Without it, every active check self-skips.
- **Inputs, not guesses** — each active check needs operator-supplied engagement
  context (test-account sessions, sample URLs, sandbox endpoints). A check whose
  inputs are missing self-skips with a note instead of inventing a target.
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

## Running active (stage-3) checks

Active checks need (1) the active-testing acknowledgment and (2) an engagement
config. In the UI, tick the red "Enable active checks" box and paste JSON into
the engagement box; via the API, send `accept_destructive_risk: true` and an
`engagement` object. **Point them at test/staging, not production.** Sessions are
supplied as already-authenticated cookies/headers (the scanner never logs in or
handles raw credentials).

```jsonc
{
  "accounts": [
    {"label": "alice", "headers": {"Cookie": "session=A..."}, "role": "user"},
    {"label": "bob",   "headers": {"Cookie": "session=B..."}, "role": "user"},
    {"label": "admin", "headers": {"Cookie": "session=C..."}, "role": "admin"}
  ],
  "idor_targets": [{"url": "https://app/api/orders/1001", "id_value": "1001"}],
  "cart":    {"endpoint": "https://app/api/cart", "base_body": {"quantity":1,"price":10},
              "quantity_field":"quantity","price_field":"price","coupon_field":"coupon"},
  "privesc": {"admin_only_urls": ["https://app/admin/users"],
              "update_endpoint": "https://app/api/profile", "update_method":"PATCH",
              "role_fields": {"isAdmin": true}, "verify_url": "https://app/api/profile"},
  "xss_targets": [{"submit_url":"https://app/api/comments","method":"POST",
                   "fields":{"author":"t","body":"__CANARY__"},
                   "verify_urls":["https://app/comments"]}],
  "chat":   {"endpoint":"https://app/api/chat","message_field":"message",
             "response_text_path":"reply"},
  "upload": {"endpoint":"https://app/api/upload","file_field":"file",
             "served_url_prefix":"https://app/uploads"},
  "authorized_subdomains": ["staging.app.com"]
}
```

Each check self-skips (with a note in the report) if its inputs are absent, so
you can supply only the ones you have. The bundled test target exercises all of
them — see the stage-3 e2e tests for a complete engagement example.

### Optional external tools
Set `config.enable_adapters: true` (and accept active-testing risk). When
`nuclei` or `testssl.sh` are on PATH they run as a second opinion folded into the
report; otherwise it is a no-op. Nuclei is invoked without `-ev` (2026 CVEs) and
scoped to the target URL.

## Architecture

```
app/
  authorization.py   # auth gate + scope lock (safety spine)
  http_client.py     # rate-limited, scope-enforcing, method-gating, logging client
  scanner.py         # orchestrator + active-testing gate
  engagement.py      # operator-supplied context for active checks
  adapters.py        # optional Nuclei / testssl.sh enrichment (+ parsers)
  checks/            # one module per check (pluggable registry)
    secrets_exposure.py  admin_paths.py  security_headers.py        # stage 2
    idor.py  price_tampering.py  auth_session.py  privilege_escalation.py
    xss_injection.py  prompt_injection.py  file_upload.py  dev_subdomains.py
    external_tools.py                                              # stage 3
  reporting.py       # Markdown + professional HTML report
  db.py              # SQLite: scans, authorizations, findings, request_log
  main.py            # FastAPI + local UI
patterns/            # editable detection content (regex rules, path lists)
testtarget/          # deliberately-vulnerable loopback app for E2E testing
tests/               # unit + end-to-end tests (34)
```

Adding a check = drop a module in `app/checks/` that yields `Finding`s and
calls `register(...)`.

## Tests

```bash
cd viberepair-scan
python -m pytest -q
```
