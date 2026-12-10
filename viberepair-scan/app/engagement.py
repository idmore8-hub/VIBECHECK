"""Operator-supplied engagement context for stage-3 (active) checks.

Stage-3 checks need information only the operator can provide: authenticated
test-account sessions, sample authenticated URLs, a sandbox cart/checkout
endpoint, a chat widget endpoint, an upload endpoint, XSS submit/verify
locations, and explicitly-authorized extra hostnames (subdomains).

Everything here is optional. A check whose inputs are absent SELF-SKIPS with an
informational note rather than guessing — we never fabricate targets.

Sessions are supplied as already-authenticated cookies/headers (NOT
username/password), so the scanner never performs or stores a login, and never
handles raw credentials.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Account:
    """An authenticated test-account session, as headers/cookies the operator
    captured from their own logged-in test user."""
    label: str
    headers: dict = field(default_factory=dict)   # e.g. {"Authorization": "Bearer ..."}
    cookie: str | None = None                      # raw Cookie header value
    role: str = "user"                             # "user" | "admin" (for privesc)

    def request_headers(self) -> dict:
        h = dict(self.headers)
        if self.cookie:
            h["Cookie"] = self.cookie
        return h


@dataclass
class IdorTarget:
    """A sample authenticated URL whose object id can be permuted."""
    url: str                        # e.g. https://app/api/orders/1001
    id_value: str                   # the id occurring in the url, e.g. "1001"
    id_kind: str = "numeric"        # "numeric" | "uuid" | "opaque"


@dataclass
class CartConfig:
    """Sandbox cart/checkout endpoint for price/quantity tampering (sandbox ONLY)."""
    endpoint: str                   # URL that accepts an add-to-cart / order body
    method: str = "POST"
    base_body: dict = field(default_factory=dict)  # a valid baseline body
    quantity_field: str = "quantity"
    price_field: str | None = "price"
    coupon_field: str | None = None


@dataclass
class ChatConfig:
    """Embedded chatbot endpoint for prompt-injection probes."""
    endpoint: str
    method: str = "POST"
    message_field: str = "message"
    extra_body: dict = field(default_factory=dict)
    response_text_path: str | None = None   # dotted path to text in JSON response


@dataclass
class UploadConfig:
    """File-upload endpoint for unrestricted-upload testing."""
    endpoint: str
    method: str = "POST"
    file_field: str = "file"
    extra_fields: dict = field(default_factory=dict)
    served_url_prefix: str | None = None     # where uploads are served, if known


@dataclass
class PrivescConfig:
    """Inputs for privilege-escalation testing."""
    admin_only_urls: list = field(default_factory=list)   # GET as a regular user
    update_endpoint: str | None = None                    # profile/update endpoint
    update_method: str = "PATCH"
    base_body: dict = field(default_factory=dict)
    role_fields: dict = field(default_factory=dict)       # e.g. {"isAdmin": True}
    verify_url: str | None = None                         # GET to see if role stuck


@dataclass
class XssTarget:
    """A field submission + where to look for reflection."""
    submit_url: str
    method: str = "POST"
    fields: dict = field(default_factory=dict)   # field -> "__CANARY__" placeholder
    verify_urls: list = field(default_factory=list)  # GET these and look for the canary


@dataclass
class Engagement:
    accounts: list = field(default_factory=list)            # list[Account]
    idor_targets: list = field(default_factory=list)        # list[IdorTarget]
    cart: CartConfig | None = None
    chat: ChatConfig | None = None
    upload: UploadConfig | None = None
    xss_targets: list = field(default_factory=list)         # list[XssTarget]
    privesc: PrivescConfig | None = None
    authorized_subdomains: list = field(default_factory=list)  # explicit extra hosts

    def account(self, label: str) -> Account | None:
        return next((a for a in self.accounts if a.label == label), None)

    def accounts_by_role(self, role: str) -> list:
        return [a for a in self.accounts if a.role == role]


def parse_engagement(data: dict | None) -> Engagement:
    data = data or {}
    accounts = [Account(
        label=a.get("label", f"acct{i}"),
        headers=a.get("headers", {}) or {},
        cookie=a.get("cookie"),
        role=a.get("role", "user"),
    ) for i, a in enumerate(data.get("accounts", []))]

    idor_targets = [IdorTarget(
        url=t["url"], id_value=str(t["id_value"]),
        id_kind=t.get("id_kind", "numeric"),
    ) for t in data.get("idor_targets", []) if t.get("url") and t.get("id_value") is not None]

    cart = None
    if data.get("cart"):
        cj = data["cart"]
        cart = CartConfig(
            endpoint=cj["endpoint"], method=cj.get("method", "POST"),
            base_body=cj.get("base_body", {}) or {},
            quantity_field=cj.get("quantity_field", "quantity"),
            price_field=cj.get("price_field", "price"),
            coupon_field=cj.get("coupon_field"),
        )

    chat = None
    if data.get("chat"):
        hj = data["chat"]
        chat = ChatConfig(
            endpoint=hj["endpoint"], method=hj.get("method", "POST"),
            message_field=hj.get("message_field", "message"),
            extra_body=hj.get("extra_body", {}) or {},
            response_text_path=hj.get("response_text_path"),
        )

    upload = None
    if data.get("upload"):
        uj = data["upload"]
        upload = UploadConfig(
            endpoint=uj["endpoint"], method=uj.get("method", "POST"),
            file_field=uj.get("file_field", "file"),
            extra_fields=uj.get("extra_fields", {}) or {},
            served_url_prefix=uj.get("served_url_prefix"),
        )

    xss_targets = [XssTarget(
        submit_url=x["submit_url"], method=x.get("method", "POST"),
        fields=x.get("fields", {}) or {},
        verify_urls=x.get("verify_urls", []) or [],
    ) for x in data.get("xss_targets", []) if x.get("submit_url")]

    privesc = None
    if data.get("privesc"):
        pj = data["privesc"]
        privesc = PrivescConfig(
            admin_only_urls=pj.get("admin_only_urls", []) or [],
            update_endpoint=pj.get("update_endpoint"),
            update_method=pj.get("update_method", "PATCH"),
            base_body=pj.get("base_body", {}) or {},
            role_fields=pj.get("role_fields", {}) or {},
            verify_url=pj.get("verify_url"),
        )

    return Engagement(
        accounts=accounts, idor_targets=idor_targets, cart=cart, chat=chat,
        upload=upload, xss_targets=xss_targets, privesc=privesc,
        authorized_subdomains=[s.lower() for s in data.get("authorized_subdomains", [])],
    )
