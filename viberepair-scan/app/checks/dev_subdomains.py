"""Check 11 — Subdomain / exposed dev-environment check.

Resolves a short fixed list of dev/staging subdomain prefixes for the target's
apex domain (DNS only — low impact). For any that exist, it HTTP-probes ONLY the
hostnames the operator explicitly authorized (each subdomain is a separate host,
outside the original scope); others are reported as "exists, not probed" so the
operator can decide whether to authorize them.
"""
from __future__ import annotations

import socket
from typing import Iterable

from .. import patterns_loader as P
from ..http_client import RequestBudgetExceeded, ScopeViolation
from .base import CheckContext, CheckMeta, Finding, Severity, register

CATEGORY = "Dev/staging subdomain exposure"

_GATED = ("login", "sign in", "signin", "unauthorized", "forbidden",
          "access denied", "password")


class DevSubdomainsCheck:
    id = "dev_subdomains"
    category = CATEGORY
    name = "Dev/staging subdomain exposure"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        apex = ctx.scope.host
        if apex.startswith("www."):
            apex = apex[4:]
        authorized = set(ctx.engagement.authorized_subdomains) if ctx.engagement else set()

        resolved_any = False
        for prefix in P.dev_subdomain_prefixes():
            candidate = f"{prefix}.{apex}"
            if candidate == ctx.scope.host:
                continue
            if not self._resolves(candidate):
                continue
            resolved_any = True

            if candidate in authorized:
                yield from self._probe(ctx, candidate)
            else:
                yield Finding(
                    self.id, self.category, Severity.LOW,
                    f"Dev/staging subdomain exists: {candidate}",
                    location=candidate,
                    evidence=f"DNS resolves for {candidate} (not HTTP-probed — it is "
                             "outside the authorized scope).",
                    impact="Dev/staging/admin subdomains are often unprotected copies "
                           "of the real app with the same data and weaker controls.",
                    fix=f"If you own {candidate}, authorize it for a scan (add it to "
                        "authorized subdomains) and ensure it requires authentication "
                        "and is not a public copy of production.")

        if not resolved_any:
            yield Finding(
                self.id, self.category, Severity.INFO,
                "No common dev/staging subdomains resolved",
                location=apex,
                evidence="None of the common prefixes (dev., staging., test., ...) "
                         f"resolved for {apex}.",
                impact="No obvious dev/staging subdomains were found via DNS.",
                fix="No action needed; consider a dedicated subdomain enumeration "
                    "tool (e.g. subfinder) for thorough discovery.")

    @staticmethod
    def _resolves(host: str) -> bool:
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(4.0)
        try:
            socket.getaddrinfo(host, None)
            return True
        except Exception:
            return False
        finally:
            socket.setdefaulttimeout(old)

    def _probe(self, ctx, candidate) -> Iterable[Finding]:
        url = f"https://{candidate}/"
        try:
            r = ctx.http.get(url, check_id=self.id, note=f"authorized dev probe {candidate}",
                             max_bytes=16384)
        except ScopeViolation:
            return
        except RequestBudgetExceeded:
            raise
        except Exception as e:
            yield Finding(self.id, self.category, Severity.INFO,
                          f"Authorized dev subdomain did not respond: {candidate}",
                          location=url, evidence=str(e))
            return
        if r.status_code == 200 and not any(m in (r.text or "").lower() for m in _GATED):
            yield Finding(
                self.id, self.category, Severity.HIGH,
                f"Exposed dev/staging environment: {candidate}",
                location=url,
                evidence=f"HTTP 200 with a non-login page at {url}.",
                impact="A reachable dev/staging site is frequently a full copy of "
                       "production with real data, debug mode on, and weaker auth — a "
                       "common way attackers get the real app's data.",
                fix="Put dev/staging behind authentication (SSO/VPN/basic auth or IP "
                    "allow-list), use non-production data, and disable debug features.")
        else:
            yield Finding(
                self.id, self.category, Severity.INFO,
                f"Authorized dev subdomain appears gated: {candidate}",
                location=url,
                evidence=f"HTTP {r.status_code}"
                         + (" with a login/forbidden page" if r.status_code == 200 else ""),
                impact="The subdomain exists but does not serve an open page (good).",
                fix="No action needed if access is intentionally restricted.")


register(CheckMeta(
    id="dev_subdomains", category=CATEGORY, name="Dev/staging subdomain exposure",
    stage=3, destructive=False, implemented=True, factory=DevSubdomainsCheck,
))
