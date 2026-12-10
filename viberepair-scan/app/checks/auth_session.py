"""Check 5 — Auth / session weaknesses.

Read-only observations: session tokens exposed in URLs, and Set-Cookie flags
(Secure / HttpOnly / SameSite). Active reset/login-code probing is intentionally
NOT performed automatically (it risks lockouts / looks like brute force); this
check reports guidance for that instead of attempting it.
"""
from __future__ import annotations

from typing import Iterable
from urllib.parse import parse_qs, urlparse

from ..http_client import RequestBudgetExceeded, ScopeViolation
from .base import CheckContext, CheckMeta, Finding, Severity, register

CATEGORY = "Auth & session weaknesses"

_TOKEN_PARAMS = {"token", "sid", "sessionid", "session_id", "jwt", "auth",
                 "access_token", "accesstoken", "apikey", "api_key", "key",
                 "password", "pwd", "secret"}


class AuthSessionCheck:
    id = "auth_session"
    category = CATEGORY
    name = "Auth & session weaknesses"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        base = ctx.scope.base_url
        try:
            r = ctx.http.get(base + "/", check_id=self.id, note="session review",
                             max_bytes=16384)
        except (ScopeViolation, RequestBudgetExceeded):
            raise
        except Exception as e:
            yield Finding(self.id, self.category, Severity.INFO,
                          "Could not fetch root for session review",
                          location=base, evidence=str(e))
            return

        yield from self._cookie_flags(ctx, r)
        yield from self._tokens_in_urls(ctx, r)

        # Guidance only — we do not brute-force codes.
        yield Finding(
            self.id, self.category, Severity.INFO,
            "Reset/login code strength not auto-tested",
            location=base,
            evidence="VibeRepair-Scan does not brute-force verification codes.",
            impact="Short numeric codes (e.g. 4-digit) with no attempt limit are "
                   "guessable, but testing that automatically risks account lockouts "
                   "and looks like an attack.",
            fix="Manually verify: reset/OTP codes are long and random, expire quickly, "
                "are single-use, and lock or rate-limit after a few failed attempts.")

    def _cookie_flags(self, ctx, r) -> Iterable[Finding]:
        is_https = ctx.scope.scheme == "https"
        for _, raw in r.cookies:
            attrs = [p.strip().lower() for p in raw.split(";")]
            name = attrs[0].split("=", 1)[0] if attrs else "cookie"
            flags = set(a.split("=", 1)[0] for a in attrs[1:])
            looks_session = any(k in name.lower() for k in
                                ("sess", "sid", "auth", "token", "jwt", "login"))
            sev = Severity.MEDIUM if looks_session else Severity.LOW

            if is_https and "secure" not in flags:
                yield self._f(name, "Secure", sev, r.url,
                              "sent over plain HTTP too, where it can be intercepted")
            if "httponly" not in flags:
                yield self._f(name, "HttpOnly", sev, r.url,
                              "readable by JavaScript, so any XSS can steal it")
            if not any(a.startswith("samesite") for a in attrs[1:]):
                yield self._f(name, "SameSite", Severity.LOW, r.url,
                              "sent on cross-site requests, enabling CSRF")

    def _f(self, name, flag, sev, loc, why) -> Finding:
        return Finding(
            self.id, self.category, sev,
            f"Cookie '{name}' missing {flag} flag",
            location=loc,
            evidence=f"Set-Cookie for '{name}' has no {flag} attribute.",
            impact=f"Without {flag}, the cookie is {why}. "
                   "This matters most if it is a session/auth cookie.",
            fix=f"Set the {flag} attribute on this cookie "
                "(and Secure + HttpOnly + SameSite=Lax/Strict on session cookies).")

    def _tokens_in_urls(self, ctx, r) -> Iterable[Finding]:
        candidates = [r.url]
        if r.redirected_to:
            candidates.append(r.redirected_to)
        eng = ctx.engagement
        if eng:
            candidates += [t.url for t in eng.idor_targets]
            for x in eng.xss_targets:
                candidates += list(x.verify_urls) + [x.submit_url]
        seen = set()
        for url in candidates:
            if not url or url in seen:
                continue
            seen.add(url)
            q = parse_qs(urlparse(url).query)
            hit = [k for k in q if k.lower() in _TOKEN_PARAMS]
            if hit:
                yield Finding(
                    self.id, self.category, Severity.MEDIUM,
                    "Sensitive token present in URL",
                    location=url.split("?")[0],
                    evidence=f"URL query contains sensitive parameter(s): {hit}",
                    impact="Tokens in URLs leak via browser history, server/proxy "
                           "logs, and the Referer header sent to third parties — "
                           "letting someone replay the session or reset flow.",
                    fix="Carry tokens in headers or POST bodies, not query strings; "
                        "use short-lived, single-use tokens for reset/verify links.")


register(CheckMeta(
    id="auth_session", category=CATEGORY, name="Auth & session weaknesses",
    stage=3, destructive=False, implemented=True, factory=AuthSessionCheck,
))
