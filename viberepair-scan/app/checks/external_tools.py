"""Optional enrichment check: runs Nuclei / testssl.sh when the operator enabled
adapters and the binaries are present. Off by default; self-skips otherwise.

Note: these external tools make their own network requests, which the scanner's
HTTP client cannot rate-limit or scope-enforce. They are therefore opt-in and
scoped to the single target host/URL.
"""
from __future__ import annotations

from typing import Iterable

from .. import adapters
from .base import CheckContext, CheckMeta, Finding, Severity, register

CATEGORY = "External tool enrichment"
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
        "low": Severity.LOW, "info": Severity.INFO}


class ExternalToolsCheck:
    id = "external_tools"
    category = CATEGORY
    name = "External tool enrichment (Nuclei / testssl.sh)"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        if not getattr(ctx.config, "enable_adapters", False):
            yield Finding(self.id, self.category, Severity.INFO,
                          "External tool enrichment not enabled",
                          impact="Optional Nuclei/testssl.sh enrichment was not "
                                 "requested for this scan.",
                          fix="Enable adapters to use installed external tools as a "
                              "second opinion.")
            return

        tools = adapters.available_tools()
        ran = False
        if tools.get("nuclei"):
            ran = True
            results, err = adapters.run_nuclei(ctx.scope.base_url + "/")
            if err:
                yield self._note("Nuclei", err)
            for r in results:
                yield self._to_finding(r)
        if tools.get("testssl.sh"):
            ran = True
            results, err = adapters.run_testssl(ctx.scope.netloc)
            if err:
                yield self._note("testssl.sh", err)
            for r in results:
                yield self._to_finding(r)

        if not ran:
            yield Finding(self.id, self.category, Severity.INFO,
                          "No external tools found on PATH",
                          impact="Adapters were enabled but neither Nuclei nor "
                                 "testssl.sh is installed.",
                          fix="Install Nuclei (>=3.10.0) and/or testssl.sh to enable "
                              "this enrichment.")

    def _note(self, tool, msg) -> Finding:
        return Finding(self.id, self.category, Severity.INFO,
                       f"{tool} did not produce results",
                       evidence=msg, impact=f"{tool} enrichment was attempted.",
                       fix="Check the tool is installed and the target is reachable.")

    def _to_finding(self, r: dict) -> Finding:
        return Finding(
            check_id=r["check_id"], category=r["category"],
            severity=_SEV.get(r["severity"], Severity.INFO),
            title=r["title"], location=r.get("location"),
            evidence=r.get("evidence"), impact=r.get("impact"), fix=r.get("fix"),
        )


register(CheckMeta(
    id="external_tools", category=CATEGORY,
    name="External tool enrichment (Nuclei / testssl.sh)",
    stage=3, destructive=False, implemented=True, factory=ExternalToolsCheck,
))
