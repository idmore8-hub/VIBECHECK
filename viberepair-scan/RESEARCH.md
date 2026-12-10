# Research: existing open-source tooling vs. VibeRepair-Scan checks

**Task:** Before hand-writing checks, evaluate established open-source scanners we
could wrap or borrow from, and decide per check category whether to delegate or
build. Tools evaluated: **Nuclei**, **OWASP ZAP**, **trufflehog / gitleaks**,
**testssl.sh**, **Nikto**. (Also noted where relevant: **subfinder/amass** for
subdomains.)

## TL;DR recommendation

Build VibeRepair-Scan as a **pure-Python core** (no mandatory external binaries)
with **optional "enrichment" adapters** that shell out to these tools *if they are
present on PATH*. Rationale:

- None of these tools are installed in our target runtime (verified: `nuclei`,
  `zap.sh`, `testssl.sh`, `nikto`, `gitleaks`, `trufflehog`, `subfinder` are all
  absent). Requiring them would make the tool un-runnable out of the box.
- The **highest-value, differentiated checks** the spec asks for — IDOR,
  price/quantity tampering, privilege-escalation diffing, prompt injection on
  chatbots, the authorization gate, and the plain-English business report — have
  **no good off-the-shelf equivalent**. That is the product.
- The **commodity checks** (secret regexes, exposed-path lists, missing security
  headers) are cheap to hand-write correctly in Python and more reliable than
  spawning a heavy external process we can't guarantee exists. But we should
  **borrow the detection content** (regex rule sets, template path lists) from the
  mature projects rather than invent our own from zero.

So: **borrow content, not binaries.** Where a tool *is* installed, offer it as an
optional second opinion.

## Per-check mapping

| # | Check | Best existing tool | Decision |
|---|-------|--------------------|----------|
| 1a | Secrets in client-side JS/CSS | gitleaks / trufflehog regex rules | **Hand-write** the fetch+grep (these tools scan *files/git*, not a live site's linked assets). **Borrow** gitleaks' regex rule shapes + our own public-vs-secret classifier. |
| 1b | Reachable `/.env`, `/.git/config`, `/config.json`, `*.bak` | Nuclei `exposures/` + `files/` templates; Nikto | **Hand-write** a small fixed path prober. Borrow path list from Nuclei exposures. |
| 2 | Unauth admin/debug paths | Nuclei `exposed-panels/`; Nikto | **Hand-write** fixed wordlist prober (shared with 1b). |
| 3 | IDOR | — (none automate this safely) | **Hand-write.** Needs two authed accounts + scope logic. |
| 4 | Price/quantity tampering | — (business logic) | **Hand-write.** Sandbox-gated. |
| 5 | Auth/session weaknesses | ZAP passive (cookie flags); testssl.sh (TLS) | **Hand-write** cookie-flag + token-in-URL review; optional testssl.sh for TLS. |
| 6 | Priv-esc via request tampering | — (business logic) | **Hand-write.** Needs two accounts (regular+admin). |
| 7 | XSS / injection canaries | ZAP active, Nuclei DAST | **Hand-write** safe canary approach; optionally defer deep fuzzing to ZAP if installed. |
| 8 | Prompt injection on chatbots | — (nothing mainstream) | **Hand-write.** Novel; this is a differentiator. |
| 9 | Unrestricted file upload | some Nuclei templates | **Hand-write** (context-specific extension/content-type test). |
| 10 | Missing security headers / misconfig | Nuclei `misconfiguration/`; testssl.sh `-H`; ZAP passive | **Hand-write** (trivial + reliable in Python). Optional testssl.sh/ZAP cross-check. |
| 11 | Subdomain / dev-env | subfinder, amass, Nuclei dns | **Hand-write** small fixed-prefix DNS+HTTP probe. |

## Tool-by-tool notes

### Nuclei (ProjectDiscovery)
- Templated scanner; community template repo carries roughly **~780 exposed-panel**,
  **~308 exposures**, **~361 misconfiguration** templates (counts approximate, vary by
  mirror/date). Directly relevant to checks **1b, 2, 10**.
- **Security caveat (2026):** several advisories affect the `-env-vars`/`-ev` flag —
  a malicious target can make multi-step templates leak the *host's* environment
  variables. CVE-2026-41645 patched in 3.8.0; CVE-2026-76805 (incomplete fix) fixed
  in 3.10.0. **If we ever wrap Nuclei, never pass `-ev`, and pin >= 3.10.0.**
- Verdict: good optional enrichment for path/panel/header checks; we borrow its
  exposure path list. Not a hard dependency.

### OWASP ZAP
- Driven headless via the **Automation Framework** (one YAML plan:
  `zap.sh -cmd -autorun plan.yaml`) or **daemon + REST API** (`zap.sh -daemon`).
  Passive rules (v73, Apr 2026) and active rules (v81) now tag alerts to OWASP
  Top 10:2025. Passive scanner covers cookie flags and security headers — overlaps
  checks **5 and 10**; active scanner overlaps **7**.
- Verdict: heavyweight (JVM). Best offered as an **optional deep-scan** the operator
  opts into, not a core dependency. Our canary-based XSS (check 7) stays in-house
  because it's safer and more targeted than a full active scan.

### gitleaks / trufflehog
- Both **regex-based secret detectors** (trufflehog adds entropy + *live credential
  verification*; gitleaks ~150 regex rules, `--no-git` to scan a plain directory).
- Both scan **files / git history / buckets**, *not* a live website's linked JS/CSS.
  So for check **1a** we still fetch assets ourselves, then apply regex rules.
- **We borrow the rule *shapes*** (AWS, Stripe, Google, JWT, generic `api_key=`) and
  add the thing neither does for us: a **public-by-design vs. secret** classifier so
  Stripe/Google *publishable* keys are Info, not Critical (spec requirement).
- **Safety:** trufflehog's "verify" feature actively calls the provider to test a
  key. We deliberately **do not** verify/redeem keys — detect, mask (first/last 4),
  log location only. So we use the *rules*, never the verify mode.

### testssl.sh
- Thorough TLS/cipher checker; `-H`/`--headers` also reviews HSTS and other security
  headers; `--jsonfile-pretty out.json` for machine output. Overlaps check **10**
  (HSTS) and the TLS side of check **5**.
- Verdict: excellent **optional** TLS cross-check (TLS depth is out of scope for our
  hand-written header check). Pure bash, easy to shell out to when present.

### Nikto
- Classic Perl web-server scanner: dangerous files/CGIs, outdated server banners,
  config issues. Overlaps checks **1b, 2, 10**. Noisy and easily flagged as an
  attack by WAFs/IDS.
- Verdict: optional. Our fixed, rate-limited wordlist is quieter and more
  authorization-friendly than Nikto's broad probing.

### subfinder / amass (for check 11)
- Proper subdomain enumeration (passive sources, brute force). Our v1 only needs a
  **short fixed-prefix probe** (`dev.`, `staging.`, `test.`, `admin.`), so we
  hand-write it; subfinder is the upgrade path if the operator wants breadth —
  and crucially, enumerated hosts are **out of the authorized scope** until the
  operator explicitly authorizes them.

## Consequences for the build
1. Zero mandatory third-party scanner binaries; runs anywhere Python 3.11+ runs.
2. A `tools/` adapter layer (future) can detect and invoke Nuclei/testssl.sh/ZAP as
   optional enrichment, surfaced in the report as "corroborating evidence."
3. Detection *content* (regex rules, path lists) is seeded from the mature projects
   and kept in editable `patterns/*.yaml` so it can be updated without code changes.

## Sources
- [projectdiscovery/nuclei (GitHub)](https://github.com/projectdiscovery/nuclei) · [Nuclei templates intro](https://www.mintlify.com/projectdiscovery/nuclei/templates/introduction) · [CVE-2026-41645](https://osv.dev/vulnerability/CVE-2026-41645) · [CVE-2026-76805](https://feedly.com/cve/CVE-2026-76805)
- [testssl/testssl.sh (GitHub)](https://github.com/testssl/testssl.sh) · [testssl.1 man page (Debian)](https://manpages.debian.org/bookworm/testssl.sh/testssl.1.en.html)
- [gitleaks vs trufflehog comparison (Jit)](https://www.jit.io/resources/appsec-tools/trufflehog-vs-gitleaks-a-detailed-comparison-of-secret-scanning-tools) · [trunk.io: gitleaks](https://trunk.io/linters/security/gitleaks)
- [ZAP Automation Framework docs](https://www.zaproxy.org/docs/automate/automation-framework/) · [ZAP Updates May 2026](https://www.zaproxy.org/blog/2026-06-02-zap-updates-may-2026/)
