"""Check 1 — Exposed secrets in client-side code + accidentally-served files.

Read-only. Fetches the target HTML and its linked JS/CSS (and inline scripts),
greps for secret patterns, and classifies each hit as a real secret vs. a
public-by-design key. Also probes a small fixed list of commonly-exposed
sensitive files (/.env, /.git/config, ...).

SAFETY: matched values are NEVER used, redeemed, or verified. Evidence is masked
to first/last 4 characters. Bodies are size-capped by the HTTP client.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from html.parser import HTMLParser
from typing import Iterable
from urllib.parse import urljoin

from .. import patterns_loader as P
from ..http_client import ScopeViolation, RequestBudgetExceeded
from .base import Check, CheckContext, CheckMeta, Finding, Severity, mask_secret, register

CATEGORY = "Exposed secrets & sensitive files"

_SEV = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM,
    "low": Severity.LOW, "info": Severity.INFO,
}


class _AssetParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.scripts: list[str] = []
        self.styles: list[str] = []
        self.inline: list[str] = []
        self._in_script = False
        self._buf: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self._in_script = True
                self._buf = []
        elif tag == "link":
            rel = (a.get("rel") or "").lower()
            if a.get("href") and ("stylesheet" in rel or a.get("href", "").endswith(".css")):
                self.styles.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self._in_script = False
            self.inline.append("".join(self._buf))

    def handle_data(self, data):
        if self._in_script:
            self._buf.append(data)


def _looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    return any(ph in low for ph in P.placeholder_denylist())


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


# Characters that mean the "value" is really a code fragment / template literal,
# not a credential. Minified JS is full of these (e.g. `apiKey:${this.x}`).
_CODE_CHARS = set("${}()+%<>:;,`\\ \t\n*&|!?^")
_KEYISH = re.compile(r"[A-Za-z0-9_\-./=~]+")


def _is_plausible_secret(value: str) -> bool:
    """Strict gate for LOW-confidence / contextual patterns, so we don't flag
    minified-code fragments or public config as if they were secrets."""
    v = value.strip().strip("'\"`")
    if len(v) < 12:
        return False
    if any(ch in _CODE_CHARS for ch in v):
        return False
    if not _KEYISH.fullmatch(v):
        return False
    # Real keys/tokens almost always mix letters and digits.
    if not (any(c.isalpha() for c in v) and any(c.isdigit() for c in v)):
        return False
    # Low-entropy strings (repeated words, dotted identifiers) are not secrets.
    return _shannon_entropy(v) >= 3.0


def _scan_text(text: str, source: str) -> list[dict]:
    """Return raw hits: [{rule, value, severity, visibility, source}]."""
    hits = []
    for rule in P.secret_rules():
        for m in rule["_re"].finditer(text):
            # Prefer a capture group (the actual secret) when present.
            value = m.group(1) if m.groups() else m.group(0)
            if not value or _looks_like_placeholder(value):
                continue
            # Loose/contextual rules must pass a secret-likeness gate to cut the
            # false positives seen in minified bundles and public config.
            if rule.get("visibility") == "context" and not _is_plausible_secret(value):
                continue
            hits.append({
                "rule": rule,
                "value": value,
                "source": source,
            })
    return hits


class SecretsExposureCheck:
    id = "secrets_client_code"
    category = CATEGORY
    name = "Exposed secrets in client-side code"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        base = ctx.scope.base_url
        seen: set[tuple] = set()

        # 1a. Fetch main page.
        try:
            root = ctx.http.get(base + "/", check_id=self.id, note="main page")
        except (ScopeViolation, RequestBudgetExceeded):
            raise
        except Exception as e:
            yield Finding(self.id, self.category, Severity.INFO,
                          "Could not fetch target root",
                          location=base, evidence=str(e),
                          impact="The scanner could not reach the site root.",
                          fix="Confirm the URL is correct and reachable.")
            return

        parser = _AssetParser()
        try:
            parser.feed(root.text)
        except Exception:
            pass

        texts = [(base + "/", root.text)]
        for inline in parser.inline:
            texts.append((base + "/ (inline <script>)", inline))

        # Fetch linked same-origin assets (capped).
        asset_urls = []
        for ref in parser.scripts + parser.styles:
            absu = urljoin(base + "/", ref)
            asset_urls.append(absu)
        fetched = 0
        for absu in asset_urls:
            if fetched >= ctx.config.max_assets:
                break
            try:
                if not ctx.http.robots_allows(absu):
                    continue
                r = ctx.http.get(absu, check_id=self.id, note="linked asset")
                texts.append((absu, r.text))
                fetched += 1
            except ScopeViolation:
                # off-origin asset (CDN etc.) — out of authorized scope, skip.
                continue
            except RequestBudgetExceeded:
                raise
            except Exception:
                continue

        # Grep all collected text.
        for source, text in texts:
            for hit in _scan_text(text, source):
                rule = hit["rule"]
                key = (rule["id"], hit["value"], source)
                if key in seen:
                    continue
                seen.add(key)
                yield self._finding_for(rule, hit["value"], source)

        # 1b. Probe accidentally-served sensitive files.
        yield from self._probe_sensitive_files(ctx)

    def _finding_for(self, rule: dict, value: str, source: str) -> Finding:
        vis = rule.get("visibility", "context")
        sev = _SEV.get(rule.get("severity", "medium"), Severity.MEDIUM)
        masked = mask_secret(value)

        if vis == "public":
            impact = (
                f"This is a {rule['name']} — a key that is DESIGNED to be public "
                "and shipped in client code. No action needed beyond confirming it "
                "has the proper usage restrictions applied."
            )
            fix = (
                "No removal required. For Google keys, apply HTTP-referrer/API "
                "restrictions in the cloud console. For Stripe publishable keys, "
                "ensure the matching SECRET key (sk_...) is NOT in client code."
            )
        elif vis == "context":
            impact = (
                f"A possible secret ({rule['name']}) was found in client-visible "
                "code. It may be a real credential or a harmless value — review it."
            )
            fix = (
                "Confirm whether this is a real secret. If so, rotate it, remove it "
                "from client code, and move it behind a server-side endpoint."
            )
        else:  # secret
            impact = (
                f"A {rule['name']} is exposed in client-visible code. Anyone who "
                "views source can copy it and act as your application — e.g. run up "
                "cloud charges, read your database, or make payments on your account."
            )
            fix = (
                "Treat this key as compromised: ROTATE it immediately, remove it "
                "from all client-side code, and serve any functionality that needs "
                "it from a server-side endpoint that keeps the key secret."
            )

        return Finding(
            check_id=self.id, category=self.category, severity=sev,
            title=f"{rule['name']} found in client-side code",
            location=source,
            evidence=f"Pattern '{rule['id']}' matched value {masked}",
            impact=impact, fix=fix,
        )

    def _probe_sensitive_files(self, ctx: CheckContext) -> Iterable[Finding]:
        base = ctx.scope.base_url
        for entry in P.sensitive_files():
            path = entry["path"]
            url = base + path
            try:
                r = ctx.http.get(url, check_id="sensitive_files",
                                 note=f"sensitive file probe {path}",
                                 max_bytes=4096)
            except RequestBudgetExceeded:
                raise
            except ScopeViolation:
                continue
            except Exception:
                continue

            if not self._looks_served(r, path):
                continue

            sev = _SEV.get(entry.get("severity", "medium"), Severity.MEDIUM)
            snippet = self._sanitized_snippet(r.text)
            yield Finding(
                check_id="sensitive_files", category=self.category, severity=sev,
                title=f"Sensitive file is publicly reachable: {path}",
                location=url,
                evidence=(f"HTTP {r.status_code}; first bytes (sanitized): "
                          f"{snippet}" if snippet else f"HTTP {r.status_code}"),
                impact=entry.get("why", "A sensitive file is served publicly."),
                fix=(f"Block public access to {path}. Remove the file from the web "
                     "root, deny it at the web server/CDN, and rotate any secrets it "
                     "contained (treat them as leaked)."),
            )

    @staticmethod
    def _looks_served(r, path: str) -> bool:
        if r.status_code != 200:
            return False
        body = (r.text or "").strip()
        if not body:
            return False
        # Reject SPA fallbacks: many apps return index.html (200) for everything.
        low = body[:600].lower()
        if "<!doctype html" in low or "<html" in low:
            # .DS_Store / sql / sqlite shouldn't be HTML; env/config rarely are.
            if path.endswith((".env", ".json", ".bak", ".sql", ".sqlite3", ".yml",
                              ".yaml", "config", "HEAD", ".DS_Store", "credentials")):
                return False
        return True

    @staticmethod
    def _sanitized_snippet(text: str, limit: int = 160) -> str:
        if not text:
            return ""
        # Mask anything that looks like KEY=VALUE or a long token.
        s = text[:limit]
        s = re.sub(r"(=)([^\s]{6,})", lambda m: m.group(1) + mask_secret(m.group(2)), s)
        s = s.replace("\n", "\\n").replace("\r", "")
        return s


register(CheckMeta(
    id="secrets_client_code", category=CATEGORY,
    name="Exposed secrets in client-side code & sensitive files",
    stage=2, destructive=False, implemented=True,
    factory=SecretsExposureCheck,
))
