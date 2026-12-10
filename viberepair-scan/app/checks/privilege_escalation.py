"""Check 6 — Privilege escalation via request tampering.

Two sub-tests, using a regular and (optionally) an admin test account:
  A. Broken access control: can the regular account reach an admin-only URL?
  B. Mass assignment: can the regular account set a privileged field
     (isAdmin / role / permissions) on itself via an update endpoint?

Sub-test B mutates state, so the whole check is gated behind active-testing
acceptance and should target test/staging.
"""
from __future__ import annotations

from typing import Iterable

from ..http_client import MethodNotPermitted, RequestBudgetExceeded, ScopeViolation
from .base import CheckContext, CheckMeta, Finding, Severity, register, skip_note

CATEGORY = "Privilege escalation"

_LOGIN_MARKERS = ("login", "sign in", "signin", "unauthorized", "forbidden",
                  "access denied", "please log in")


class PrivilegeEscalationCheck:
    id = "privilege_escalation"
    category = CATEGORY
    name = "Privilege escalation"
    destructive = True

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        eng = ctx.engagement
        if not eng or not eng.privesc or not eng.accounts:
            yield skip_note(self.id, self.category,
                            "needs a regular test account and a privilege-escalation "
                            "config (admin-only URLs and/or an update endpoint)")
            return

        regulars = eng.accounts_by_role("user") or eng.accounts
        reg = regulars[0]
        admins = eng.accounts_by_role("admin")
        admin = admins[0] if admins else None
        pc = eng.privesc

        yield from self._access_control(ctx, pc, reg, admin)
        yield from self._mass_assignment(ctx, pc, reg)

    def _get(self, ctx, url, headers, note):
        try:
            return ctx.http.get(url, check_id=self.id, headers=headers, note=note,
                                max_bytes=40000)
        except (ScopeViolation, RequestBudgetExceeded):
            raise
        except Exception:
            return None

    def _access_control(self, ctx, pc, reg, admin) -> Iterable[Finding]:
        for url in pc.admin_only_urls:
            r = self._get(ctx, url, reg.request_headers(), f"admin-url as {reg.label}")
            if r is None:
                continue
            if r.status_code in (401, 403, 404):
                yield Finding(self.id, self.category, Severity.INFO,
                              f"Admin URL correctly denied to regular user: {url}",
                              location=url,
                              evidence=f"Regular account got HTTP {r.status_code}.",
                              impact="Access control appears enforced here (good).",
                              fix="No action needed for this URL.")
                continue
            if r.status_code == 200 and not self._looks_gated(r.text):
                # Optionally confirm admin actually sees a real page here.
                confirm = ""
                if admin is not None:
                    ra = self._get(ctx, url, admin.request_headers(),
                                   f"admin-url as {admin.label}")
                    if ra is not None and ra.status_code == 200:
                        confirm = " (admin account also receives this page)"
                yield Finding(
                    self.id, self.category, Severity.CRITICAL,
                    f"Broken access control: regular user reaches admin URL {url}",
                    location=url,
                    evidence=f"Regular account {reg.label} received HTTP 200 with a "
                             f"non-login page{confirm}.",
                    impact="A normal user can reach admin-only functionality. Depending "
                           "on the page this can mean reading all data or performing "
                           "admin actions.",
                    fix="Enforce a server-side role check on every admin route; return "
                        "403/404 to non-admins. Never rely on hiding the link.")

    def _mass_assignment(self, ctx, pc, reg) -> Iterable[Finding]:
        if not pc.update_endpoint or not pc.role_fields:
            return
        body = {**pc.base_body, **pc.role_fields}
        try:
            r = ctx.http.request(pc.update_method, pc.update_endpoint, check_id=self.id,
                                 headers=reg.request_headers(), json_body=body,
                                 note="mass-assignment role injection", max_bytes=20000)
        except (ScopeViolation, RequestBudgetExceeded, MethodNotPermitted):
            raise
        except Exception:
            return

        accepted = 200 <= r.status_code < 300
        reflected = any(str(v).lower() in (r.text or "").lower()
                        for v in pc.role_fields.values())

        # Verify whether the privileged field actually stuck.
        stuck = False
        if pc.verify_url:
            rv = self._get(ctx, pc.verify_url, reg.request_headers(),
                           "mass-assignment verify")
            if rv is not None:
                stuck = any(f"{k}" in (rv.text or "") and str(v).lower() in (rv.text or "").lower()
                            for k, v in pc.role_fields.items())

        if stuck or (accepted and reflected):
            yield Finding(
                self.id, self.category, Severity.CRITICAL,
                "Mass assignment: regular user can set a privileged field",
                location=pc.update_endpoint,
                evidence=f"Sending {list(pc.role_fields)} as a regular user returned "
                         f"HTTP {r.status_code}"
                         + ("; value confirmed on the account afterwards" if stuck
                            else "; value reflected in the response") + ".",
                impact="A normal user can promote themselves to admin by adding a "
                       "field (e.g. isAdmin=true) to a request. Full account/data "
                       "takeover.",
                fix="Never bind client-supplied fields straight onto your user model. "
                    "Use an explicit allow-list of updatable fields; set roles only "
                    "through a separate, admin-authorized path.")
        elif accepted:
            yield Finding(
                self.id, self.category, Severity.LOW,
                "Update endpoint accepted a request containing role fields",
                location=pc.update_endpoint,
                evidence=f"HTTP {r.status_code}; privileged field not observed to take "
                         "effect. Manually confirm it was ignored, not silently stored.",
                impact="The endpoint did not reject extra privileged fields; confirm "
                       "they are ignored server-side.",
                fix="Explicitly reject or ignore unknown/privileged fields and verify.")

    @staticmethod
    def _looks_gated(text: str) -> bool:
        low = (text or "").lower()
        return any(m in low for m in _LOGIN_MARKERS)


register(CheckMeta(
    id="privilege_escalation", category=CATEGORY, name="Privilege escalation",
    stage=3, destructive=True, implemented=True, factory=PrivilegeEscalationCheck,
))
