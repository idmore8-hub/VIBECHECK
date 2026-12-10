"""Runtime configuration for VibeRepair-Scan.

Defaults are deliberately CONSERVATIVE so a scan never looks like or causes a
denial of service. Operators can relax them per run, but the safe values are
the ones that ship.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, asdict
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
PATTERNS_DIR = BASE_DIR / "patterns"
STATIC_DIR = Path(__file__).resolve().parent / "static"

# Honest, identifiable user agent. We do NOT impersonate a browser and we never
# embed operator identity (email, name) in outbound requests.
DEFAULT_USER_AGENT = (
    f"VibeRepair-Scan/0.2 (+authorized-security-testing; read-only)"
)


@dataclass
class ScanConfig:
    """Per-scan safety + behaviour settings."""

    # --- Rate limiting (conservative defaults) ---
    requests_per_second: float = 1.0        # cap outbound request rate
    max_concurrency: int = 2                 # simultaneous in-flight requests
    per_request_timeout_s: float = 15.0
    max_requests_per_scan: int = 400         # hard ceiling; scan aborts if hit

    # --- Fetch limits (avoid downloading huge bodies) ---
    max_body_bytes: int = 3_000_000          # 3 MB per asset
    max_assets: int = 60                     # linked JS/CSS files to pull

    # --- Behaviour ---
    user_agent: str = DEFAULT_USER_AGENT
    follow_redirects: bool = True
    verify_tls: bool = True                  # never silently disable TLS verify
    respect_robots: bool = True              # skip paths disallowed by robots.txt

    # --- Risk gate (stage 3 / active checks) ---
    # The single active-testing acknowledgment. When False the scanner is
    # read-only: the HTTP client permits only GET/HEAD and every stage-3 (active)
    # check self-skips. When True the operator has accepted the risk of active
    # testing on a target they own/control (ideally test/staging), and the client
    # additionally permits POST/PUT/PATCH/DELETE.
    accept_destructive_risk: bool = False

    # --- Optional external-tool enrichment (off by default) ---
    # When True AND the binary is on PATH, run Nuclei / testssl.sh as a second
    # opinion and fold their results into the report. Heavier and noisier; the
    # pure-Python checks do not depend on them.
    enable_adapters: bool = False

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict | None) -> "ScanConfig":
        data = data or {}
        known = {f: data[f] for f in cls.__dataclass_fields__ if f in data}
        return cls(**known)


# Database location (override with VIBEREPAIR_DB).
DB_PATH = Path(os.environ.get("VIBEREPAIR_DB", str(BASE_DIR / "viberepair_scan.db")))
