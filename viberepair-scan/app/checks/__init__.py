"""Check registry bootstrap.

Importing this package registers all checks. Stage-2 (passive) checks are
implemented; stage-3 (active/destructive) checks are registered as planned
placeholders so the UI and API can present the full catalogue, with
`implemented=False`. Stage-3 checks will additionally gate on
`config.accept_destructive_risk` and require operator-supplied test accounts /
sandbox context.
"""
from __future__ import annotations

from .base import (  # noqa: F401
    Check, CheckContext, CheckMeta, Finding, Severity,
    all_checks, implemented_checks, get, register,
)

# Importing each module runs its register(...) call.
from . import secrets_exposure  # noqa: F401  (check 1)
from . import admin_paths       # noqa: F401  (check 2)
from . import security_headers  # noqa: F401  (check 10)

# --- Stage 3 planned checks (not yet implemented) ----------------------------
_PLANNED = [
    ("idor", "IDOR / insecure direct object reference",
     "Insecure direct object reference", True),
    ("price_tampering", "Price/quantity tampering",
     "Price & quantity tampering (sandbox only)", True),
    ("auth_session", "Auth/session weaknesses",
     "Auth & session weaknesses", True),
    ("privilege_escalation", "Privilege escalation via request tampering",
     "Privilege escalation", True),
    ("xss_injection", "XSS / injection in user-controlled fields",
     "XSS / injection (safe canaries)", True),
    ("prompt_injection", "Prompt injection on embedded chatbots",
     "Chatbot prompt injection", True),
    ("file_upload", "Unrestricted file upload",
     "Unrestricted file upload", True),
    ("dev_subdomains", "Subdomain / exposed dev-environment check",
     "Dev/staging subdomain exposure", False),
]

for _id, _cat, _name, _destructive in _PLANNED:
    register(CheckMeta(
        id=_id, category=_cat, name=_name, stage=3,
        destructive=_destructive, implemented=False, factory=None,
    ))
