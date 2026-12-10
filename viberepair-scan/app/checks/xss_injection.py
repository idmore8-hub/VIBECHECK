"""Check 7 — XSS / injection in user-controlled fields (safe canaries).

Submits a UNIQUE, INERT canary into operator-specified fields, then checks the
verify URLs for whether the canary comes back unescaped (raw <tag>) — proof that
output encoding is missing — vs. properly HTML-encoded.

The canary is a custom tag with a random nonce and NO event handlers or script,
so it proves the encoding failure without doing anything harmful even if a
browser renders it. State is written, so the check is gated behind
active-testing acceptance and should target test/staging accounts.
"""
from __future__ import annotations

import secrets
from typing import Iterable

from ..http_client import MethodNotPermitted, RequestBudgetExceeded, ScopeViolation
from .base import CheckContext, CheckMeta, Finding, Severity, register, skip_note

CATEGORY = "XSS / injection (safe canaries)"
PLACEHOLDER = "__CANARY__"


class XssInjectionCheck:
    id = "xss_injection"
    category = CATEGORY
    name = "XSS / injection (safe canaries)"
    destructive = True

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        eng = ctx.engagement
        if not eng or not eng.xss_targets:
            yield skip_note(self.id, self.category,
                            "needs an XSS target (a field submission URL and verify "
                            "URL(s) to check for reflection)")
            return

        headers = eng.accounts[0].request_headers() if eng.accounts else {}
        for t in eng.xss_targets:
            yield from self._test(ctx, t, headers)

    def _test(self, ctx, t, headers) -> Iterable[Finding]:
        nonce = "vrsxss" + secrets.token_hex(3)
        raw = f"<{nonce}>MARK</{nonce}>"          # inert: no handlers, no script
        escaped = f"&lt;{nonce}&gt;"

        body = {k: (raw if v == PLACEHOLDER else v) for k, v in t.fields.items()}
        try:
            if t.method.upper() == "GET":
                # encode as query params
                from urllib.parse import urlencode
                sep = "&" if "?" in t.submit_url else "?"
                ctx.http.get(t.submit_url + sep + urlencode(body), check_id=self.id,
                             headers=headers, note="xss canary submit (GET)")
            else:
                ctx.http.request(t.method, t.submit_url, check_id=self.id,
                                 headers=headers, json_body=body,
                                 note="xss canary submit")
        except (ScopeViolation, RequestBudgetExceeded, MethodNotPermitted):
            raise
        except Exception as e:
            yield Finding(self.id, self.category, Severity.INFO,
                          "Could not submit XSS canary",
                          location=t.submit_url, evidence=str(e))
            return

        verify_urls = t.verify_urls or [t.submit_url]
        found_any = False
        for vurl in verify_urls:
            try:
                r = ctx.http.get(vurl, check_id=self.id, headers=headers,
                                 note="xss canary verify", max_bytes=200000)
            except (ScopeViolation, RequestBudgetExceeded):
                raise
            except Exception:
                continue
            text = r.text or ""
            if raw in text:
                found_any = True
                yield Finding(
                    self.id, self.category, Severity.HIGH,
                    "Reflected/stored XSS: input is rendered without encoding",
                    location=vurl,
                    evidence=f"The injected canary tag <{nonce}> came back UNescaped "
                             f"in the page (not HTML-encoded).",
                    impact="User input is written into the page without output "
                           "encoding, so an attacker can inject <script> and run "
                           "code in victims' browsers — stealing sessions, acting as "
                           "the user, defacing the page.",
                    fix="HTML-encode all user-controlled output for its context "
                        "(or use a framework's auto-escaping), and add a "
                        "Content-Security-Policy as defence in depth.")
            elif escaped in text or nonce in text:
                found_any = True
                yield Finding(
                    self.id, self.category, Severity.INFO,
                    "Input stored and correctly HTML-encoded",
                    location=vurl,
                    evidence=f"The canary nonce appears HTML-encoded/neutralised.",
                    impact="Output encoding appears to be working for this field (good).",
                    fix="No action needed for this field.")
        if not found_any:
            yield Finding(
                self.id, self.category, Severity.INFO,
                "XSS canary not observed at verify URL(s)",
                location=t.submit_url,
                evidence="The canary was not found (escaped or raw) where expected.",
                impact="Could not confirm reflection; the field may not render here, "
                       "or may need a different verify URL.",
                fix="Point verify_urls at the page where this field is displayed.")


register(CheckMeta(
    id="xss_injection", category=CATEGORY, name="XSS / injection (safe canaries)",
    stage=3, destructive=True, implemented=True, factory=XssInjectionCheck,
))
