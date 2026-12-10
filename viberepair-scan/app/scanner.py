"""Scan orchestrator: runs selected checks against an authorized scope and
persists findings. Enforces the active-testing (stage-3) gate.
"""
from __future__ import annotations

from . import db
from .authorization import Scope
from .checks import CheckContext, get as get_check
from .config import ScanConfig
from .engagement import Engagement
from .http_client import MethodNotPermitted, RequestBudgetExceeded, ScanHTTPClient


def _extra_hosts(engagement: Engagement | None) -> set[str]:
    if not engagement:
        return set()
    return {h.lower() for h in engagement.authorized_subdomains}


def run_scan(scan_id: int, scope: Scope, config: ScanConfig,
             categories: list[str], engagement: Engagement | None = None,
             db_path=None) -> dict:
    """Run the scan synchronously. Returns a small summary dict."""
    db.set_scan_status(scan_id, "running", db_path=db_path)
    findings_count = 0
    skipped: list[str] = []
    errors: list[str] = []

    try:
        with ScanHTTPClient(scope, config, scan_id, db_path=db_path,
                            extra_allowed_hosts=_extra_hosts(engagement)) as http:
            http.load_robots()
            ctx = CheckContext(scope=scope, http=http, config=config,
                               scan_id=scan_id, engagement=engagement)

            for check_id in categories:
                meta = get_check(check_id)
                if meta is None:
                    skipped.append(f"{check_id}: unknown check")
                    continue
                if not meta.implemented or meta.factory is None:
                    skipped.append(f"{check_id}: not implemented in this version")
                    continue
                # Stage-3 gate: active checks require the risk acknowledgment.
                if meta.stage >= 3 and not config.accept_destructive_risk:
                    skipped.append(
                        f"{check_id}: active (stage-3) check skipped — requires the "
                        "active-testing risk acknowledgment on a target you control")
                    continue

                check = meta.factory()
                try:
                    for finding in check.run(ctx):
                        db.add_finding(scan_id, finding.to_dict(), db_path=db_path)
                        findings_count += 1
                except RequestBudgetExceeded as e:
                    errors.append(str(e))
                    break
                except MethodNotPermitted as e:
                    errors.append(f"{check_id}: {e}")
                except Exception as e:
                    errors.append(f"{check_id}: {type(e).__name__}: {e}")

            req_total = http.request_count

        db.set_scan_status(scan_id, "done",
                           error="; ".join(errors) if errors else None,
                           db_path=db_path)
        return {
            "scan_id": scan_id, "status": "done", "findings": findings_count,
            "requests": req_total, "skipped": skipped, "errors": errors,
        }
    except Exception as e:
        db.set_scan_status(scan_id, "error", error=str(e), db_path=db_path)
        return {"scan_id": scan_id, "status": "error", "error": str(e),
                "skipped": skipped}
