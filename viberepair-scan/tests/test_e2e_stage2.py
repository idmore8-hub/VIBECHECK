"""End-to-end: run a real scan against the bundled vulnerable target and assert
the passive checks fire with correct severities and classification.
"""
from __future__ import annotations

from app import db
from app.authorization import parse_scope
from app.config import ScanConfig
from app.scanner import run_scan


def _run(target_url, tmp_db, categories=None):
    db.init_db(tmp_db)
    scope = parse_scope(target_url)
    config = ScanConfig(requests_per_second=0)  # no delay in tests
    cats = categories or ["secrets_client_code", "admin_debug_paths", "security_headers"]
    scan_id = db.create_scan(scope.base_url, scope.host_key(),
                             config.to_dict(), cats, db_path=tmp_db)
    db.record_authorization(scan_id, scope.base_url, scope.host_key(), True,
                            "I own this target or have explicit written authorization to test it.",
                            "pytest", False, db_path=tmp_db)
    summary = run_scan(scan_id, scope, config, cats, db_path=tmp_db)
    findings = db.get_findings(scan_id, db_path=tmp_db)
    return summary, findings, scan_id


def _titles(findings):
    return [f["title"] for f in findings]


def test_scan_completes(vuln_server, tmp_db):
    summary, findings, _ = _run(vuln_server, tmp_db)
    assert summary["status"] == "done"
    assert len(findings) > 0


def test_detects_exposed_secret_keys(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    crit = [f for f in findings if f["severity"] == "critical"]
    # Stripe secret in inline script and/or bundled JS should be critical.
    assert any("Stripe Secret Key" in f["title"] for f in crit), _titles(findings)


def test_publishable_key_is_info_not_critical(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    pub = [f for f in findings if "Publishable" in f["title"]]
    assert pub, "publishable key not detected"
    assert all(f["severity"] == "info" for f in pub), _titles(findings)


def test_google_key_is_info(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    g = [f for f in findings if "Google API Key" in f["title"]]
    assert g and all(f["severity"] == "info" for f in g)


def test_detects_dotenv_and_gitconfig(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    locs = " ".join((f.get("location") or "") for f in findings)
    assert "/.env" in locs
    assert "/.git/config" in locs
    envf = [f for f in findings if f.get("location", "").endswith("/.env")]
    assert envf and envf[0]["severity"] == "critical"


def test_exposed_admin_is_high(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    admin = [f for f in findings if f.get("location", "").endswith("/admin")]
    assert admin, _titles(findings)
    assert admin[0]["severity"] == "high"


def test_login_form_dashboard_downgraded_to_info(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    dash = [f for f in findings if f.get("location", "").endswith("/dashboard")]
    # A gated login form should be reported as info, not medium/high.
    assert all(f["severity"] == "info" for f in dash)


def test_missing_csp_and_cors_and_errorpage(vuln_server, tmp_db):
    _, findings, _ = _run(vuln_server, tmp_db)
    titles = " ".join(_titles(findings))
    assert "Content-Security-Policy" in titles
    cors = [f for f in findings if "CORS" in f["title"]]
    assert cors and cors[0]["severity"] == "high"
    assert any("stack trace" in t or "verbose" in t.lower() for t in _titles(findings))


def test_no_out_of_scope_requests(vuln_server, tmp_db):
    _, _, scan_id = _run(vuln_server, tmp_db)
    reqs = db.get_request_log(scan_id, db_path=tmp_db)
    assert reqs, "no requests logged"
    assert all(r["in_scope"] == 1 for r in reqs), \
        [r["url"] for r in reqs if r["in_scope"] == 0]


def test_evidence_is_masked(vuln_server, tmp_db):
    from testtarget.vulnerable_app import FAKE_STRIPE_SECRET, FAKE_AWS_KEY
    _, findings, _ = _run(vuln_server, tmp_db)
    # No full fake secret should appear verbatim in evidence.
    joined = " ".join((f.get("evidence") or "") for f in findings)
    assert FAKE_STRIPE_SECRET not in joined
    assert FAKE_AWS_KEY not in joined
