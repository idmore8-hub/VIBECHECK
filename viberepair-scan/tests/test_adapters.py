"""Unit tests for the optional external-tool adapters' parsers (no binary needed)."""
from __future__ import annotations

from app.adapters import available_tools, parse_nuclei_jsonl, parse_testssl_json


def test_available_tools_shape():
    t = available_tools()
    assert set(t) == {"nuclei", "testssl.sh"}  # values are path-or-None


def test_parse_nuclei_jsonl():
    jsonl = (
        '{"template-id":"missing-csp","type":"http","matched-at":"https://x/",'
        '"info":{"name":"Missing CSP","severity":"medium","description":"No CSP"}}\n'
        'not-json-line\n'
        '{"template-id":"tech","info":{"name":"Tech detect","severity":"info"},'
        '"matched-at":"https://x/"}\n'
    )
    out = parse_nuclei_jsonl(jsonl)
    assert len(out) == 2
    assert out[0]["severity"] == "medium"
    assert out[0]["check_id"] == "nuclei"
    assert "Missing CSP" in out[0]["title"]


def test_parse_testssl_json_skips_ok():
    data = ('[{"id":"HSTS","ip":"1.2.3.4","severity":"LOW","finding":"no HSTS"},'
            '{"id":"cipher","severity":"OK","finding":"fine"}]')
    out = parse_testssl_json(data)
    assert len(out) == 1          # "OK" dropped
    assert out[0]["severity"] == "low"
    assert out[0]["check_id"] == "testssl"


def test_parsers_tolerate_garbage():
    assert parse_nuclei_jsonl("") == []
    assert parse_testssl_json("not json") == []
