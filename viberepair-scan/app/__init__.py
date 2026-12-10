"""VibeRepair-Scan: an authorization-gated web vulnerability scanner.

v1 implements the passive/read-only checks (stage 2): exposed client-side
secrets, accidentally-served sensitive files, unauthenticated admin/debug
paths, and missing security headers. Active/destructive checks are staged and
gated separately.
"""

__version__ = "0.2.0"
