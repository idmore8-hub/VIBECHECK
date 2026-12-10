"""Precision tests for the contextual secret filter (regression for the
false positives seen scanning a real Next.js site)."""
from __future__ import annotations

from app.checks.secrets_exposure import _is_plausible_secret, _scan_text


def test_rejects_minified_code_fragments():
    # Exact shapes observed in real minified bundles.
    for junk in ("${this.apiKey}", "+this.method:", "%filtered%",
                 "this.someKey", "a.b.c.d.e.f", "React.createElement"):
        assert not _is_plausible_secret(junk), junk


def test_rejects_short_or_wordy_values():
    assert not _is_plausible_secret("password")      # too short / no digit
    assert not _is_plausible_secret("true")
    assert not _is_plausible_secret("enabled12")     # <12 chars


def test_accepts_realistic_keys():
    assert _is_plausible_secret("AbC123dEf456GhI789jkLmno")   # mixed, long
    assert _is_plausible_secret("ghp_aB3xZ9kLmN2pQ7rS5tU8vW1yC4dE6fG0hJ")


def test_generic_rule_ignores_code_but_catches_real_assignment():
    minified = 'return{apiKey:${this.k},token:"+e.method:",secret:"%filtered%"}'
    assert _scan_text(minified, "x") == []    # no false positives

    real = 'const c={api_key:"AbC123dEf456GhI789jkLmno"}'
    hits = _scan_text(real, "x")
    assert any(h["rule"]["id"] == "generic-api-key-assignment" for h in hits)
