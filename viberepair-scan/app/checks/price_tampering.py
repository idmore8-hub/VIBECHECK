"""Check 4 — Price / quantity tampering (SANDBOX ONLY).

Against an operator-designated sandbox cart/checkout endpoint, attempt known
client-trust manipulations (negative quantity, negative/decimal price in the
body, repeated coupon redemption) and report whether the server re-validates
server-side (rejects, good) or trusts the client input (accepts, bad).

This check MUTATES state, so it only runs when the active-testing risk is
accepted, and the operator is responsible for pointing it at a sandbox/test
cart — never a live production transaction.
"""
from __future__ import annotations

from typing import Iterable

from ..http_client import MethodNotPermitted, RequestBudgetExceeded, ScopeViolation
from .base import CheckContext, CheckMeta, Finding, Severity, register, skip_note

CATEGORY = "Price / quantity tampering (sandbox)"


class PriceTamperingCheck:
    id = "price_tampering"
    category = CATEGORY
    name = "Price & quantity tampering (sandbox only)"
    destructive = True

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        eng = ctx.engagement
        if not eng or not eng.cart:
            yield skip_note(self.id, self.category,
                            "needs a sandbox cart/checkout endpoint configuration")
            return

        cart = eng.cart
        headers = eng.accounts[0].request_headers() if eng.accounts else {}

        baseline = self._send(ctx, cart, cart.base_body, headers, "baseline valid body")
        base_ok = baseline is not None and 200 <= baseline.status_code < 300

        # 1) Negative quantity
        if cart.quantity_field:
            body = {**cart.base_body, cart.quantity_field: -1}
            r = self._send(ctx, cart, body, headers, "negative quantity")
            yield from self._judge(r, base_ok, "negative quantity (-1)",
                                   cart.quantity_field,
                                   "A negative quantity can produce a negative line "
                                   "total that credits the attacker (pays them to "
                                   "'buy').")

        # 2) Manipulated price in the body
        if cart.price_field:
            for val, label in ((0.01, "price set to 0.01"), (-1, "negative price")):
                body = {**cart.base_body, cart.price_field: val}
                r = self._send(ctx, cart, body, headers, label)
                yield from self._judge(r, base_ok, label, cart.price_field,
                                       "If the server trusts a price sent by the "
                                       "client, an attacker sets their own price and "
                                       "buys anything for almost nothing.")

        # 3) Coupon reuse
        if cart.coupon_field:
            c1 = self._send(ctx, cart, {**cart.base_body}, headers, "coupon apply #1")
            c2 = self._send(ctx, cart, {**cart.base_body}, headers, "coupon apply #2")
            if (c1 and c2 and 200 <= c1.status_code < 300 and 200 <= c2.status_code < 300):
                yield Finding(
                    self.id, self.category, Severity.MEDIUM,
                    "Coupon/discount appears redeemable repeatedly",
                    location=cart.endpoint,
                    evidence=f"Two identical coupon applications both returned "
                             f"2xx (HTTP {c1.status_code}, {c2.status_code}).",
                    impact="A single-use discount that can be applied repeatedly lets "
                           "an attacker stack discounts to near-zero prices.",
                    fix="Enforce coupon single-use/limits server-side and record "
                        "redemptions atomically. Confirm the resulting totals manually.")

    def _send(self, ctx, cart, body, headers, note):
        try:
            return ctx.http.request(cart.method, cart.endpoint, check_id=self.id,
                                    headers=headers, json_body=body, note=note,
                                    max_bytes=20000)
        except (ScopeViolation, RequestBudgetExceeded, MethodNotPermitted):
            raise
        except Exception:
            return None

    def _judge(self, r, base_ok, label, field, impact) -> Iterable[Finding]:
        if r is None:
            return
        if 200 <= r.status_code < 300:
            reflected = field and field in (r.text or "")
            yield Finding(
                self.id, self.category, Severity.HIGH,
                f"Server accepted a tampered value: {label}",
                location=r.url,
                evidence=f"Manipulated request returned HTTP {r.status_code}"
                         + (f"; '{field}' is reflected in the response" if reflected
                            else "") + ". Manually confirm the computed total.",
                impact=impact + " Confirm the order total server-side before treating "
                       "as exploitable (a 2xx alone is suggestive, not proof).",
                fix="Re-validate all price/quantity values on the server from "
                    "trusted data (your catalogue), never from the client request. "
                    "Reject negative/zero/implausible values.")
        elif 400 <= r.status_code < 500:
            yield Finding(
                self.id, self.category, Severity.INFO,
                f"Server rejected tampered value: {label}",
                location=r.url,
                evidence=f"Manipulated request returned HTTP {r.status_code} (rejected).",
                impact="Server-side validation appears to be working for this case (good).",
                fix="No action needed for this case.")


register(CheckMeta(
    id="price_tampering", category=CATEGORY,
    name="Price & quantity tampering (sandbox only)",
    stage=3, destructive=True, implemented=True, factory=PriceTamperingCheck,
))
