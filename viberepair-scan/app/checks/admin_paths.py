"""Check 2 — Common unauthenticated admin/debug paths.

Read-only. GETs a short fixed list of admin/debug paths and reports any that
return a usable page (HTTP 200 with real content) instead of a login redirect,
401/403, or 404. Heuristics try to avoid flagging a login *form* as an exposed
panel.
"""
from __future__ import annotations

from typing import Iterable

from .. import patterns_loader as P
from ..http_client import ScopeViolation, RequestBudgetExceeded
from .base import CheckContext, CheckMeta, Finding, Severity, register

CATEGORY = "Unauthenticated admin/debug paths"

_SEV = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
    "low": Severity.LOW, "info": Severity.INFO,
}

# Words that suggest the 200 response is actually a login/auth gate (not exposed).
_LOGIN_MARKERS = (
    "login", "log in", "sign in", "signin", "password", "username",
    "authenticate", "unauthorized", "forbidden", "access denied",
)


class AdminPathsCheck:
    id = "admin_debug_paths"
    category = CATEGORY
    name = "Common unauthenticated admin/debug paths"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        base = ctx.scope.base_url
        for entry in P.admin_debug_paths():
            path = entry["path"]
            url = base + path
            try:
                r = ctx.http.get(url, check_id=self.id,
                                 note=f"admin/debug probe {path}", max_bytes=8192)
            except RequestBudgetExceeded:
                raise
            except ScopeViolation:
                continue
            except Exception:
                continue

            verdict = self._classify(r, entry)
            if verdict is None:
                continue
            sev, note = verdict
            yield Finding(
                check_id=self.id, category=self.category, severity=sev,
                title=f"{path} is reachable ({note})",
                location=url,
                evidence=f"HTTP {r.status_code}"
                         + (f" -> {r.redirected_to}" if r.redirected_to else ""),
                impact=entry.get("why", "An administrative/debug path is reachable."),
                fix=(f"Require authentication for {path} (and return 404 to "
                     "unauthenticated users rather than revealing the panel). "
                     "If it is a debug endpoint, disable debug mode in production."),
            )

    def _classify(self, r, entry) -> tuple[Severity, str] | None:
        """Return (severity, note) if this is a finding, else None."""
        status = r.status_code
        base_sev = _SEV.get(entry.get("severity", "medium"), Severity.MEDIUM)

        # Clearly gated / absent -> not a finding.
        if status in (401, 403, 404, 405):
            return None
        # Redirect to a login page -> gated (good). Non-login redirect: note it low.
        if 300 <= status < 400 or r.redirected_to:
            dest = (r.redirected_to or "").lower()
            if any(m in dest for m in ("login", "signin", "auth", "account")):
                return None
        if status != 200:
            # Non-200 (incl. 5xx) is not evidence of an exposed panel here.
            # Verbose-error/stack-trace leakage is handled by the headers check.
            return None

        body = (r.text or "").lower()
        # security.txt / example files registered as info — surface as-is.
        if base_sev == Severity.INFO:
            return (Severity.INFO, "present")

        # If the page looks like a login form, it's gated — downgrade to info.
        if any(m in body for m in _LOGIN_MARKERS) and ("form" in body or "input" in body):
            return (Severity.INFO, "login form present — appears gated")

        return (base_sev, "returned 200 without an auth gate")


register(CheckMeta(
    id="admin_debug_paths", category=CATEGORY,
    name="Common unauthenticated admin/debug paths",
    stage=2, destructive=False, implemented=True,
    factory=AdminPathsCheck,
))
