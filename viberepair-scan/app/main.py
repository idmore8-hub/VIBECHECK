"""FastAPI backend + local web UI for VibeRepair-Scan."""
from __future__ import annotations

import threading

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import db, reporting
from .authorization import REQUIRED_ATTESTATION, evaluate_authorization, is_loopback
from .checks import all_checks
from .config import STATIC_DIR, ScanConfig
from .engagement import parse_engagement
from .scanner import run_scan

app = FastAPI(title="VibeRepair-Scan", version="0.2.0")


@app.on_event("startup")
def _startup() -> None:
    db.init_db()


# --------------------------------------------------------------------------- #
# Models
# --------------------------------------------------------------------------- #
class ScanRequest(BaseModel):
    target_url: str
    confirmed: bool = False
    attestation_text: str = ""
    operator_label: str | None = None
    categories: list[str] = Field(default_factory=list)
    config: dict | None = None
    accept_destructive_risk: bool = False
    engagement: dict | None = None


# --------------------------------------------------------------------------- #
# Static UI
# --------------------------------------------------------------------------- #
@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    index_file = STATIC_DIR / "index.html"
    return HTMLResponse(index_file.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Metadata
# --------------------------------------------------------------------------- #
@app.get("/api/checks")
def list_checks() -> dict:
    return {
        "required_attestation": REQUIRED_ATTESTATION,
        "checks": [
            {
                "id": m.id, "category": m.category, "name": m.name,
                "stage": m.stage, "destructive": m.destructive,
                "implemented": m.implemented,
            }
            for m in all_checks()
        ],
        "default_config": ScanConfig().to_dict(),
    }


# --------------------------------------------------------------------------- #
# Scans
# --------------------------------------------------------------------------- #
@app.post("/api/scans")
def create_scan(req: ScanRequest) -> dict:
    decision = evaluate_authorization(req.target_url, req.confirmed, req.attestation_text)
    if not decision.allowed:
        # Record the refused attempt for the audit trail, then reject.
        raise HTTPException(status_code=403, detail={
            "error": "authorization_required",
            "reason": decision.reason,
            "required_attestation": REQUIRED_ATTESTATION,
        })

    scope = decision.scope
    config = ScanConfig.from_dict(req.config)
    config.accept_destructive_risk = bool(req.accept_destructive_risk)
    engagement = parse_engagement(req.engagement)

    # Default to passive (stage-2) checks only; active checks must be chosen.
    categories = req.categories or [m.id for m in all_checks()
                                    if m.implemented and m.stage == 2]

    scan_id = db.create_scan(scope.base_url, scope.host_key(),
                             config.to_dict(), categories)
    db.record_authorization(
        scan_id, scope.base_url, scope.host_key(), req.confirmed,
        req.attestation_text, req.operator_label, config.accept_destructive_risk,
    )

    # Run in a background thread so the UI can poll for results as they arrive.
    thread = threading.Thread(
        target=run_scan, args=(scan_id, scope, config, categories),
        kwargs={"engagement": engagement}, daemon=True,
    )
    thread.start()

    return {
        "scan_id": scan_id, "status": "running", "scope": scope.base_url,
        "categories": categories, "loopback": is_loopback(scope),
    }


@app.get("/api/scans")
def list_scans() -> dict:
    return {"scans": db.list_scans()}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int) -> dict:
    scan = db.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    findings = db.get_findings(scan_id)
    counts = {s: 0 for s in ["critical", "high", "medium", "low", "info"]}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return {
        "scan": scan, "findings": findings, "counts": counts,
        "authorization": db.get_authorization(scan_id),
        "request_count": len(db.get_request_log(scan_id)),
    }


@app.get("/api/scans/{scan_id}/requests")
def get_scan_requests(scan_id: int) -> dict:
    if db.get_scan(scan_id) is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return {"requests": db.get_request_log(scan_id)}


@app.get("/api/scans/{scan_id}/report.html", response_class=HTMLResponse)
def report_html(scan_id: int) -> HTMLResponse:
    try:
        data = reporting.build_report_data(scan_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="scan not found")
    return HTMLResponse(reporting.render_html(data))


@app.get("/api/scans/{scan_id}/report.md", response_class=PlainTextResponse)
def report_md(scan_id: int) -> PlainTextResponse:
    try:
        data = reporting.build_report_data(scan_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="scan not found")
    return PlainTextResponse(reporting.render_markdown(data),
                             media_type="text/markdown")
