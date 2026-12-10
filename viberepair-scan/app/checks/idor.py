"""Check 3 — IDOR / insecure direct object reference.

Given two authenticated test-account sessions and a sample URL that account A
can access (containing A's object id), test whether account B can read the same
object, and whether A can reach neighbouring ids. Read-only (GET only).

A control request with NO credentials guards against false positives on public
endpoints: if the unauthenticated response already matches, the data is public,
not an IDOR.
"""
from __future__ import annotations

from typing import Iterable

from ..http_client import RequestBudgetExceeded, ScopeViolation
from .base import CheckContext, CheckMeta, Finding, Severity, register, skip_note

CATEGORY = "IDOR / insecure direct object reference"


def _norm(text: str) -> str:
    return " ".join((text or "").split())[:4000]


def _similar(a: str, b: str) -> bool:
    a, b = _norm(a), _norm(b)
    if not a or not b:
        return False
    if a == b:
        return True
    # length-based similarity for near-identical bodies
    shorter, longer = sorted((len(a), len(b)))
    if longer == 0 or shorter / longer < 0.85:
        return False
    return a[:500] == b[:500]


class IdorCheck:
    id = "idor"
    category = CATEGORY
    name = "IDOR / insecure direct object reference"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        eng = ctx.engagement
        if not eng or len(eng.accounts) < 2 or not eng.idor_targets:
            yield skip_note(self.id, self.category,
                            "needs two test-account sessions and a sample "
                            "authenticated URL with an object id")
            return

        a, b = eng.accounts[0], eng.accounts[1]
        for t in eng.idor_targets:
            yield from self._test_target(ctx, t, a, b)

    def _get(self, ctx, url, headers, note):
        try:
            return ctx.http.get(url, check_id=self.id, headers=headers, note=note,
                                max_bytes=50000)
        except (ScopeViolation, RequestBudgetExceeded):
            raise
        except Exception:
            return None

    def _test_target(self, ctx, t, a, b) -> Iterable[Finding]:
        ra = self._get(ctx, t.url, a.request_headers(), f"IDOR baseline as {a.label}")
        if ra is None or ra.status_code != 200:
            yield Finding(self.id, self.category, Severity.INFO,
                          f"IDOR baseline not usable for {t.url}",
                          location=t.url,
                          evidence=f"Account {a.label} got HTTP "
                                   f"{ra.status_code if ra else 'error'} (expected 200).",
                          impact="Could not establish a baseline to test against.",
                          fix="Supply a URL the first test account can access (HTTP 200).")
            return

        # Control: unauthenticated. If it matches A, the endpoint is public.
        rc = self._get(ctx, t.url, {}, "IDOR control (no auth)")
        public = rc is not None and rc.status_code == 200 and _similar(rc.text, ra.text)
        if public:
            yield Finding(self.id, self.category, Severity.LOW,
                          f"Endpoint returns data without authentication: {t.url}",
                          location=t.url,
                          evidence=f"No-auth request returned HTTP {rc.status_code} "
                                   "with content matching the authenticated response.",
                          impact="This object is readable with no login at all. If it "
                                 "is meant to be private, that is a serious exposure; "
                                 "if public by design, no action needed.",
                          fix="Confirm whether this data should require authentication.")
            return  # cross-account test is moot if it's public

        # Cross-account: can B read A's object?
        rb = self._get(ctx, t.url, b.request_headers(), f"IDOR as {b.label}")
        if rb is not None and rb.status_code == 200 and _similar(rb.text, ra.text):
            yield Finding(
                self.id, self.category, Severity.CRITICAL,
                f"IDOR: account {b.label} can read account {a.label}'s object",
                location=t.url,
                evidence=f"Account {b.label} received HTTP 200 with a response "
                         f"matching {a.label}'s private object (bodies ~equal; "
                         f"{len(_norm(rb.text))} vs {len(_norm(ra.text))} chars).",
                impact="One logged-in user can read another user's private data just "
                       "by using the other user's id. This is a direct data breach of "
                       "every record exposed this way (orders, messages, profiles).",
                fix="Enforce an ownership/authorization check on the server for this "
                    "object: verify the authenticated user owns or may access the "
                    "requested id before returning it. Do not rely on the id being "
                    "unguessable.")
        elif rb is not None and rb.status_code in (401, 403, 404):
            yield Finding(self.id, self.category, Severity.INFO,
                          f"Object access correctly denied to other account: {t.url}",
                          location=t.url,
                          evidence=f"Account {b.label} received HTTP {rb.status_code}.",
                          impact="Access control appears enforced for this object (good).",
                          fix="No action needed for this object.")

        # Horizontal enumeration: can A reach a neighbouring id?
        if t.id_kind == "numeric" and t.id_value.isdigit():
            for delta in (1, -1):
                neigh = str(int(t.id_value) + delta)
                nurl = t.url.replace(t.id_value, neigh, 1)
                if nurl == t.url:
                    continue
                rn = self._get(ctx, nurl, a.request_headers(),
                               f"IDOR neighbour id {neigh} as {a.label}")
                if rn is not None and rn.status_code == 200 and not _similar(rn.text, ra.text):
                    yield Finding(
                        self.id, self.category, Severity.HIGH,
                        f"IDOR: account {a.label} can read a different object by "
                        f"changing the id ({t.id_value} -> {neigh})",
                        location=nurl,
                        evidence=f"HTTP 200 with content different from the account's "
                                 f"own object — suggests other records are enumerable.",
                        impact="A logged-in user can walk through sequential ids and "
                               "read records that are not theirs.",
                        fix="Add a server-side ownership check per object and prefer "
                            "non-sequential (random/UUID) identifiers.")
                    break


register(CheckMeta(
    id="idor", category=CATEGORY, name="IDOR / insecure direct object reference",
    stage=3, destructive=False, implemented=True, factory=IdorCheck,
))
