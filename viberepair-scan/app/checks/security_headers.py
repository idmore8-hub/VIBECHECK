"""Check 10 — Missing security headers / misconfiguration.

Read-only. Inspects response headers on the site root for common protections,
flags a dangerous CORS combo (ACAO:* with credentials), notes version
disclosure, and probes one random path to detect verbose error pages that leak
stack traces.
"""
from __future__ import annotations

from typing import Iterable

from ..authorization import is_loopback
from ..http_client import ScopeViolation, RequestBudgetExceeded
from .base import CheckContext, CheckMeta, Finding, Severity, register

CATEGORY = "Security headers & misconfiguration"

_STACK_MARKERS = (
    "traceback (most recent call last)", "werkzeug", "stack trace",
    "exception in thread", "at java.", "at org.springframework",
    "ora-0", "sql syntax", "you have an error in your sql",
    "system.exception", "microsoft .net", "fatal error:", "stacktrace",
    "nodejs", "at object.<anonymous>", "/usr/local/lib/python",
)


class SecurityHeadersCheck:
    id = "security_headers"
    category = CATEGORY
    name = "Missing security headers / misconfiguration"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        base = ctx.scope.base_url
        try:
            r = ctx.http.get(base + "/", check_id=self.id, note="header review",
                             max_bytes=16384)
        except (ScopeViolation, RequestBudgetExceeded):
            raise
        except Exception as e:
            yield Finding(self.id, self.category, Severity.INFO,
                          "Could not fetch root for header review",
                          location=base, evidence=str(e))
            return

        h = r.headers
        is_https = ctx.scope.scheme == "https"

        yield from self._header_findings(h, is_https, ctx, base)
        yield from self._cors_finding(h, base)
        yield from self._disclosure_findings(h, base)
        yield from self._verbose_error_probe(ctx, base)

    def _header_findings(self, h, is_https, ctx, base) -> Iterable[Finding]:
        csp = h.get("content-security-policy")
        if not csp:
            yield Finding(
                self.id, self.category, Severity.MEDIUM,
                "Missing Content-Security-Policy header", location=base,
                evidence="No Content-Security-Policy response header.",
                impact=("Without a CSP, a single injected script (XSS) runs with "
                        "full access to the page — the main defence-in-depth layer "
                        "against script injection is absent."),
                fix=("Add a Content-Security-Policy header. Start in report-only "
                     "mode, e.g. `Content-Security-Policy-Report-Only: default-src "
                     "'self'`, then tighten and enforce."),
            )

        xfo = h.get("x-frame-options")
        frame_ancestors = csp and "frame-ancestors" in csp.lower()
        if not xfo and not frame_ancestors:
            yield Finding(
                self.id, self.category, Severity.MEDIUM,
                "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
                location=base,
                evidence="No X-Frame-Options and no CSP frame-ancestors directive.",
                impact=("The site can be loaded inside a hidden iframe on an "
                        "attacker page and used for clickjacking — tricking a "
                        "logged-in user into clicking actions they can't see."),
                fix=("Send `X-Frame-Options: DENY` (or SAMEORIGIN) and/or a CSP "
                     "`frame-ancestors 'self'` directive."),
            )

        hsts = h.get("strict-transport-security")
        if is_https and not hsts:
            yield Finding(
                self.id, self.category, Severity.MEDIUM,
                "Missing HTTP Strict-Transport-Security (HSTS)", location=base,
                evidence="HTTPS site with no Strict-Transport-Security header.",
                impact=("Without HSTS, a user's first request can be downgraded to "
                        "plain HTTP and intercepted (SSL-stripping) on hostile "
                        "networks."),
                fix=("Add `Strict-Transport-Security: max-age=31536000; "
                     "includeSubDomains` once you are sure HTTPS is stable."),
            )
        elif not is_https and not is_loopback(ctx.scope):
            yield Finding(
                self.id, self.category, Severity.MEDIUM,
                "Site served over plain HTTP", location=base,
                evidence="Scope scheme is http://",
                impact=("Traffic (including any credentials and session cookies) "
                        "travels unencrypted and can be read or modified in transit."),
                fix="Serve the site over HTTPS and redirect HTTP to HTTPS, then add HSTS.",
            )

        if not h.get("x-content-type-options"):
            yield Finding(
                self.id, self.category, Severity.LOW,
                "Missing X-Content-Type-Options: nosniff", location=base,
                evidence="No X-Content-Type-Options header.",
                impact="Browsers may MIME-sniff responses, enabling some XSS vectors.",
                fix="Add `X-Content-Type-Options: nosniff`.",
            )

        if not h.get("referrer-policy"):
            yield Finding(
                self.id, self.category, Severity.LOW,
                "Missing Referrer-Policy", location=base,
                evidence="No Referrer-Policy header.",
                impact=("Full URLs (which may contain tokens or IDs) can leak to "
                        "third-party sites via the Referer header."),
                fix="Add e.g. `Referrer-Policy: strict-origin-when-cross-origin`.",
            )

    def _cors_finding(self, h, base) -> Iterable[Finding]:
        acao = h.get("access-control-allow-origin")
        acac = (h.get("access-control-allow-credentials") or "").lower()
        if acao == "*" and acac == "true":
            yield Finding(
                self.id, self.category, Severity.HIGH,
                "Dangerous CORS: wildcard origin with credentials", location=base,
                evidence="Access-Control-Allow-Origin: * AND "
                         "Access-Control-Allow-Credentials: true",
                impact=("Any website can make authenticated cross-origin requests to "
                        "this app on behalf of a logged-in user and read the "
                        "responses — effectively bypassing the same-origin policy."),
                fix=("Never combine `Access-Control-Allow-Origin: *` with "
                     "credentials. Echo back only an explicit allow-list of trusted "
                     "origins, and only then set Allow-Credentials: true."),
            )
        elif acao == "*":
            yield Finding(
                self.id, self.category, Severity.LOW,
                "CORS allows any origin (no credentials)", location=base,
                evidence="Access-Control-Allow-Origin: *",
                impact=("Any site can read non-credentialed responses. Usually fine "
                        "for public data, risky if the response is ever sensitive."),
                fix="Restrict Access-Control-Allow-Origin to the origins that need it.",
            )

    def _disclosure_findings(self, h, base) -> Iterable[Finding]:
        bits = []
        for hdr in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            if h.get(hdr):
                bits.append(f"{hdr}: {h[hdr]}")
        if bits:
            yield Finding(
                self.id, self.category, Severity.INFO,
                "Server/framework version disclosed in headers", location=base,
                evidence="; ".join(bits),
                impact=("Version banners help an attacker match known exploits to "
                        "your stack. Low risk alone, useful for reconnaissance."),
                fix="Suppress or genericise Server/X-Powered-By headers.",
            )

    def _verbose_error_probe(self, ctx, base) -> Iterable[Finding]:
        probe = base + "/vrs-nonexistent-a1b2c3d4"
        try:
            r = ctx.http.get(probe, check_id=self.id,
                             note="verbose-error probe", max_bytes=16384)
        except RequestBudgetExceeded:
            raise
        except Exception:
            return
        body = (r.text or "").lower()
        hit = next((m for m in _STACK_MARKERS if m in body), None)
        if hit:
            yield Finding(
                self.id, self.category, Severity.MEDIUM,
                "Verbose error page leaks stack trace / internals", location=probe,
                evidence=f"Error-page marker found: {hit!r} (HTTP {r.status_code})",
                impact=("Error pages reveal framework, file paths, library versions, "
                        "and sometimes SQL — a roadmap for an attacker. Debug mode is "
                        "likely enabled in production."),
                fix=("Disable debug mode in production and return generic error "
                     "pages. Log full details server-side only."),
            )


register(CheckMeta(
    id="security_headers", category=CATEGORY,
    name="Missing security headers / misconfiguration",
    stage=2, destructive=False, implemented=True,
    factory=SecurityHeadersCheck,
))
