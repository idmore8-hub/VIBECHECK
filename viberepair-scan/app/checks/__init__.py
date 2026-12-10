"""Check registry bootstrap.

Importing this package registers all checks. Stage-2 (passive) checks are
read-only. Stage-3 (active) checks send real test traffic and are gated by the
scanner behind the active-testing risk acknowledgment; each also self-skips when
its operator-supplied inputs are absent.
"""
from __future__ import annotations

from .base import (  # noqa: F401
    Check, CheckContext, CheckMeta, Finding, Severity,
    all_checks, implemented_checks, get, register, skip_note,
)

# Stage 2 — passive / read-only.
from . import secrets_exposure     # noqa: F401  (#1)
from . import admin_paths          # noqa: F401  (#2)
from . import security_headers     # noqa: F401  (#10)

# Stage 3 — active (gated).
from . import idor                 # noqa: F401  (#3)
from . import price_tampering      # noqa: F401  (#4)
from . import auth_session         # noqa: F401  (#5)
from . import privilege_escalation # noqa: F401  (#6)
from . import xss_injection        # noqa: F401  (#7)
from . import prompt_injection     # noqa: F401  (#8)
from . import file_upload          # noqa: F401  (#9)
from . import dev_subdomains       # noqa: F401  (#11)

# Optional external-tool enrichment (opt-in; off by default).
from . import external_tools       # noqa: F401
