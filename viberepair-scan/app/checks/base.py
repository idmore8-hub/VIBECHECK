"""Check framework: each check is a self-contained module registered here.

A check receives a CheckContext (scope + HTTP client + config) and yields
Findings. Checks must:
  * use ctx.http for ALL network access (never create their own client)
  * be read-only unless ctx.config.accept_destructive_risk is True AND the
    check declares destructive=True
  * mask any secret value before putting it in a Finding
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Protocol

from ..authorization import Scope
from ..config import ScanConfig
from ..engagement import Engagement
from ..http_client import ScanHTTPClient


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}[self.value]


@dataclass
class Finding:
    check_id: str
    category: str
    severity: Severity
    title: str
    location: str | None = None
    evidence: str | None = None          # MUST be masked/sanitized
    impact: str | None = None            # plain-English business impact
    fix: str | None = None               # concrete remediation

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "category": self.category,
            "severity": self.severity.value,
            "title": self.title,
            "location": self.location,
            "evidence": self.evidence,
            "impact": self.impact,
            "fix": self.fix,
        }


@dataclass
class CheckContext:
    scope: Scope
    http: ScanHTTPClient
    config: ScanConfig
    scan_id: int | None = None
    engagement: Engagement | None = None


class Check(Protocol):
    id: str
    category: str
    name: str
    destructive: bool

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        ...


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #
_REGISTRY: dict[str, "CheckMeta"] = {}


@dataclass
class CheckMeta:
    id: str
    category: str
    name: str
    stage: int                 # 2 = passive v1, 3 = active (planned)
    destructive: bool
    implemented: bool
    factory: object | None     # callable returning a Check instance, or None


def register(meta: CheckMeta) -> None:
    _REGISTRY[meta.id] = meta


def all_checks() -> list[CheckMeta]:
    return sorted(_REGISTRY.values(), key=lambda m: (m.stage, m.id))


def implemented_checks() -> list[CheckMeta]:
    return [m for m in all_checks() if m.implemented]


def get(check_id: str) -> CheckMeta | None:
    return _REGISTRY.get(check_id)


def skip_note(check_id: str, category: str, reason: str) -> Finding:
    """A standard INFO finding explaining why an active check did not run."""
    return Finding(
        check_id=check_id, category=category, severity=Severity.INFO,
        title=f"Check not run — {reason}",
        impact="This check was skipped because it needs operator-supplied inputs "
               "or a target configuration that was not provided.",
        fix="Provide the required engagement inputs to run this check.",
    )


def mask_secret(value: str) -> str:
    """Show first/last 4 chars only; never emit the full secret."""
    if value is None:
        return ""
    v = str(value)
    if len(v) <= 8:
        return v[0] + "***" if v else "***"
    return f"{v[:4]}…{v[-4:]} (len {len(v)})"
