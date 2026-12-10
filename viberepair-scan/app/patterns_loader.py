"""Load editable detection content (regex rules, path lists) from patterns/*.yaml."""
from __future__ import annotations

import functools
import re

import yaml

from .config import PATTERNS_DIR


@functools.lru_cache(maxsize=None)
def _load(name: str) -> dict:
    with open(PATTERNS_DIR / name, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


@functools.lru_cache(maxsize=None)
def secret_rules() -> list[dict]:
    data = _load("secrets.yaml")
    rules = []
    for r in data.get("rules", []):
        try:
            compiled = re.compile(r["regex"])
        except re.error:
            continue
        rules.append({**r, "_re": compiled})
    return rules


@functools.lru_cache(maxsize=None)
def placeholder_denylist() -> list[str]:
    return [p.lower() for p in _load("secrets.yaml").get("placeholder_denylist", [])]


@functools.lru_cache(maxsize=None)
def sensitive_files() -> list[dict]:
    return _load("paths.yaml").get("sensitive_files", [])


@functools.lru_cache(maxsize=None)
def admin_debug_paths() -> list[dict]:
    return _load("paths.yaml").get("admin_debug_paths", [])


@functools.lru_cache(maxsize=None)
def dev_subdomain_prefixes() -> list[str]:
    return _load("paths.yaml").get("dev_subdomain_prefixes", [])
