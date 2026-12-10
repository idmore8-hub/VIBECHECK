"""Unit tests for the authorization gate and scope lock."""
from __future__ import annotations

from app.authorization import (
    REQUIRED_ATTESTATION, evaluate_authorization, is_in_scope, parse_scope,
)


def test_refuses_without_confirmation():
    d = evaluate_authorization("https://example.com", False, REQUIRED_ATTESTATION)
    assert not d.allowed
    assert "not confirmed" in d.reason.lower()


def test_refuses_wrong_attestation_text():
    d = evaluate_authorization("https://example.com", True, "sure whatever")
    assert not d.allowed
    assert "attestation" in d.reason.lower()


def test_refuses_bad_scheme():
    d = evaluate_authorization("ftp://example.com", True, REQUIRED_ATTESTATION)
    assert not d.allowed


def test_allows_when_confirmed_and_matching():
    d = evaluate_authorization("https://example.com/path", True, REQUIRED_ATTESTATION)
    assert d.allowed
    assert d.scope.host == "example.com"
    assert d.scope.port == 443


def test_scope_lock_rejects_subdomain_and_other_hosts():
    scope = parse_scope("https://example.com")
    assert is_in_scope(scope, "https://example.com/admin")
    assert is_in_scope(scope, "https://example.com/a/b?c=1")
    assert not is_in_scope(scope, "https://dev.example.com/")      # subdomain
    assert not is_in_scope(scope, "https://evil.com/")             # other host
    assert not is_in_scope(scope, "https://example.com:8443/")     # other port
    assert not is_in_scope(scope, "http://example.com/")           # scheme/port 80


def test_scope_lock_rejects_offscheme():
    scope = parse_scope("http://127.0.0.1:8099")
    assert is_in_scope(scope, "http://127.0.0.1:8099/.env")
    assert not is_in_scope(scope, "http://127.0.0.1:9000/.env")
    assert not is_in_scope(scope, "file:///etc/passwd")
