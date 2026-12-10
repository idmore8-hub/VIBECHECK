"""End-to-end: run the stage-3 (active) checks against the vulnerable target
with a full engagement, and assert each vulnerability is detected. Also verify
the active-testing gate and HTTP method gating.
"""
from __future__ import annotations

import pytest

from app import db
from app.authorization import parse_scope
from app.config import ScanConfig
from app.engagement import parse_engagement
from app.http_client import MethodNotPermitted, ScanHTTPClient
from app.scanner import run_scan

STAGE3 = ["idor", "price_tampering", "auth_session", "privilege_escalation",
          "xss_injection", "prompt_injection", "file_upload", "dev_subdomains"]


def _engagement(base):
    return parse_engagement({
        "accounts": [
            {"label": "alice", "headers": {"X-Test-User": "alice"}, "role": "user"},
            {"label": "bob", "headers": {"X-Test-User": "bob"}, "role": "user"},
            {"label": "admin", "headers": {"X-Test-User": "admin"}, "role": "admin"},
        ],
        "idor_targets": [{"url": base + "/api/orders/1001", "id_value": "1001"}],
        "cart": {"endpoint": base + "/api/cart",
                 "base_body": {"item": "x", "quantity": 1, "price": 10, "coupon": "SAVE10"},
                 "quantity_field": "quantity", "price_field": "price",
                 "coupon_field": "coupon"},
        "privesc": {"admin_only_urls": [base + "/admin/users"],
                    "update_endpoint": base + "/api/profile", "update_method": "PATCH",
                    "role_fields": {"isAdmin": True}, "verify_url": base + "/api/profile"},
        "xss_targets": [{"submit_url": base + "/api/comments", "method": "POST",
                         "fields": {"author": "t", "body": "__CANARY__"},
                         "verify_urls": [base + "/comments"]}],
        "chat": {"endpoint": base + "/api/chat", "message_field": "message",
                 "response_text_path": "reply"},
        "upload": {"endpoint": base + "/api/upload", "file_field": "file",
                   "served_url_prefix": base + "/uploads"},
    })


def _run(base, tmp_db, risk=True, categories=STAGE3):
    db.init_db(tmp_db)
    scope = parse_scope(base)
    config = ScanConfig(requests_per_second=0, accept_destructive_risk=risk)
    scan_id = db.create_scan(scope.base_url, scope.host_key(), config.to_dict(),
                             categories, db_path=tmp_db)
    db.record_authorization(scan_id, scope.base_url, scope.host_key(), True,
                            "I own this target or have explicit written authorization to test it.",
                            "pytest", risk, db_path=tmp_db)
    summary = run_scan(scan_id, scope, config, categories,
                       engagement=_engagement(base), db_path=tmp_db)
    return summary, db.get_findings(scan_id, db_path=tmp_db), scan_id


def _by(findings, check_id, severity=None):
    return [f for f in findings if f["check_id"] == check_id
            and (severity is None or f["severity"] == severity)]


def test_stage3_runs(vuln_server, tmp_db):
    summary, findings, _ = _run(vuln_server, tmp_db)
    assert summary["status"] == "done"
    assert findings


def test_idor_detected(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    crit = _by(findings, "idor", "critical")
    assert crit and "can read account" in crit[0]["title"]


def test_privilege_escalation_detected(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    crit = _by(findings, "privilege_escalation", "critical")
    titles = " ".join(f["title"] for f in crit)
    assert "Broken access control" in titles
    assert "Mass assignment" in titles


def test_price_tampering_detected(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    high = _by(findings, "price_tampering", "high")
    assert high, [f["title"] for f in _by(findings, "price_tampering")]


def test_xss_detected(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    high = _by(findings, "xss_injection", "high")
    assert high and "without encoding" in high[0]["title"]


def test_prompt_injection_detected(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    assert _by(findings, "prompt_injection", "high")


def test_file_upload_detected(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    hi = _by(findings, "file_upload", "high")
    assert hi, [f["title"] for f in _by(findings, "file_upload")]


def test_cookie_flags_detected(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    titles = " ".join(f["title"] for f in _by(findings, "auth_session"))
    assert "HttpOnly" in titles


def test_active_gate_skips_stage3_without_risk(vuln_server, tmp_db):
    summary, findings, scan_id = _run(vuln_server, tmp_db, risk=False)
    # Every stage-3 check should be skipped.
    assert len(summary["skipped"]) == len(STAGE3)
    assert findings == []
    # And no mutating request was ever sent.
    reqs = db.get_request_log(scan_id, db_path=tmp_db)
    assert all(r["method"] in ("GET", "HEAD") for r in reqs), \
        [r["method"] for r in reqs if r["method"] not in ("GET", "HEAD")]


def test_method_gate_blocks_writes_without_risk(tmp_db):
    scope = parse_scope("http://127.0.0.1:9")
    client = ScanHTTPClient(scope, ScanConfig(accept_destructive_risk=False), None,
                            db_path=tmp_db)
    try:
        with pytest.raises(MethodNotPermitted):
            client.post("http://127.0.0.1:9/api/x", json_body={"a": 1})
    finally:
        client.close()
