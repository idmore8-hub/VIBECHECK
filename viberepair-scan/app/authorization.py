"""Authorization gate and scope enforcement.

This module is the safety spine of VibeRepair-Scan. Two things are enforced:

1. NO scan starts without an explicit, recorded authorization attestation.
   The operator must confirm (true) that they own or are authorized to test the
   exact target, and the confirmation is stored with a timestamp in the DB as an
   audit record.

2. SCOPE LOCK. A scan is locked to the target's host (and port). Every outbound
   request is validated against that scope by the HTTP client; off-scope URLs are
   refused and logged rather than sent. This prevents a check (or a redirect, or
   a crafted link in the target's own HTML) from walking the scanner onto a host
   the operator did not authorize.

Self-attestation is the same trust model every mainstream scanner uses (ZAP,
Nuclei, Nikto, Burp): the tool cannot *prove* ownership, so it makes the
operator assert it, records that assertion, and keeps the blast radius tight.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

# The exact phrase the operator must type/confirm. Kept explicit so the audit
# record shows informed consent, not an incidental checkbox.
REQUIRED_ATTESTATION = (
    "I own this target or have explicit written authorization to test it."
)


class AuthorizationError(Exception):
    """Raised when a scan is attempted without valid authorization."""


@dataclass(frozen=True)
class Scope:
    """The locked scope of a scan: scheme + host + port."""

    scheme: str
    host: str
    port: int

    @property
    def netloc(self) -> str:
        default = {"http": 80, "https": 443}.get(self.scheme)
        if self.port == default:
            return self.host
        return f"{self.host}:{self.port}"

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.netloc}"

    def host_key(self) -> str:
        return f"{self.host}:{self.port}"


def normalize_target(url: str) -> str:
    url = (url or "").strip()
    if not url:
        raise AuthorizationError("No target URL provided.")
    if "://" not in url:
        url = "http://" + url
    return url


def parse_scope(url: str) -> Scope:
    """Parse a target URL into a locked Scope, or raise AuthorizationError."""
    parsed = urlparse(normalize_target(url))
    if parsed.scheme not in ("http", "https"):
        raise AuthorizationError(f"Unsupported scheme: {parsed.scheme!r}. Use http/https.")
    host = (parsed.hostname or "").lower()
    if not host:
        raise AuthorizationError("Target URL has no host.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return Scope(scheme=parsed.scheme, host=host, port=port)


def is_in_scope(scope: Scope, url: str) -> bool:
    """True iff `url` targets exactly the authorized host:port.

    Subdomains are NOT in scope (dev./staging. probing is a separate, separately
    authorized check). Same host on a different port is NOT in scope.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return host == scope.host and port == scope.port


def is_loopback(scope: Scope) -> bool:
    host = scope.host
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass
class AuthorizationDecision:
    allowed: bool
    scope: Scope | None
    reason: str


def evaluate_authorization(target_url: str, confirmed: bool,
                           attestation_text: str) -> AuthorizationDecision:
    """Decide whether a scan may proceed. Pure function; no side effects."""
    try:
        scope = parse_scope(target_url)
    except AuthorizationError as e:
        return AuthorizationDecision(False, None, str(e))

    if not confirmed:
        return AuthorizationDecision(
            False, scope,
            "Authorization not confirmed. The operator must explicitly confirm "
            "ownership or written authorization before any request is sent.",
        )

    # Require the attestation text to match, so the stored record reflects what
    # the operator actually agreed to (not an empty/implicit confirmation).
    if (attestation_text or "").strip().lower() != REQUIRED_ATTESTATION.lower():
        return AuthorizationDecision(
            False, scope,
            "Authorization attestation text does not match the required "
            f"statement: {REQUIRED_ATTESTATION!r}",
        )

    return AuthorizationDecision(True, scope, "Authorized.")
