"""Scope-enforcing, rate-limited, audit-logging HTTP client.

Every request VibeRepair-Scan makes goes through here. Responsibilities:
  * refuse any out-of-scope URL (raises ScopeViolation, logs the refusal).
    Scope is the authorized host:port, plus any extra hosts the operator
    EXPLICITLY authorized (e.g. a dev subdomain).
  * gate HTTP methods: GET/HEAD always; POST/PUT/PATCH/DELETE only when the
    operator has accepted active-testing risk (config.accept_destructive_risk).
  * enforce a conservative request rate and a hard per-scan request ceiling.
  * cap how much of a response body is read.
  * record every request (and every refusal) to the DB audit log.

Checks never touch the network directly; they only use this client.
"""
from __future__ import annotations

import threading
import time
import urllib.robotparser
from dataclasses import dataclass

import httpx

from . import db
from .authorization import Scope, is_in_scope
from .config import ScanConfig

_READ_ONLY_METHODS = {"GET", "HEAD"}
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class ScopeViolation(Exception):
    """Raised when a URL falls outside the authorized scope."""


class MethodNotPermitted(Exception):
    """Raised when a write method is attempted without active-testing risk accepted."""


class RequestBudgetExceeded(Exception):
    """Raised when the per-scan request ceiling is hit."""


@dataclass
class Resp:
    url: str
    status_code: int
    headers: dict
    text: str
    nbytes: int
    cookies: list
    redirected_to: str | None = None
    method: str = "GET"


class _RateLimiter:
    def __init__(self, rps: float):
        self._min_interval = 1.0 / rps if rps > 0 else 0.0
        self._last = 0.0
        self._lock = threading.Lock()

    def wait(self) -> None:
        if self._min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            delta = now - self._last
            if delta < self._min_interval:
                time.sleep(self._min_interval - delta)
            self._last = time.monotonic()


class ScanHTTPClient:
    def __init__(self, scope: Scope, config: ScanConfig, scan_id: int | None,
                 db_path=None, extra_allowed_hosts: set[str] | None = None):
        self.scope = scope
        self.config = config
        self.scan_id = scan_id
        self.db_path = db_path
        # host:port strings the operator explicitly authorized beyond the scope.
        self.extra_allowed_hosts = set(extra_allowed_hosts or set())
        self._rate = _RateLimiter(config.requests_per_second)
        self._count = 0
        self._count_lock = threading.Lock()
        self._client = httpx.Client(
            timeout=config.per_request_timeout_s,
            follow_redirects=config.follow_redirects,
            verify=config.verify_tls,
            headers={"User-Agent": config.user_agent, "Accept": "*/*"},
            max_redirects=5,
        )
        self.robots: urllib.robotparser.RobotFileParser | None = None
        self.robots_disallow: list[str] = []

    def close(self) -> None:
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    @property
    def request_count(self) -> int:
        return self._count

    # ---- scope ----------------------------------------------------------- #
    def _host_authorized(self, url: str) -> bool:
        if is_in_scope(self.scope, url):
            return True
        # Allow explicitly-authorized extra hosts (host or host:port match).
        try:
            from urllib.parse import urlparse
            p = urlparse(url)
            host = (p.hostname or "").lower()
            port = p.port or (443 if p.scheme == "https" else 80)
        except Exception:
            return False
        return host in self.extra_allowed_hosts or f"{host}:{port}" in self.extra_allowed_hosts

    # ---- robots (advisory) ----------------------------------------------- #
    def load_robots(self) -> None:
        url = f"{self.scope.base_url}/robots.txt"
        try:
            self._rate.wait()
            r = self._client.get(url)
            self._log("GET", url, r.status_code, True, len(r.content), "robots.txt")
            if r.status_code == 200:
                rp = urllib.robotparser.RobotFileParser()
                rp.parse(r.text.splitlines())
                self.robots = rp
                for line in r.text.splitlines():
                    s = line.strip()
                    if s.lower().startswith("disallow:"):
                        val = s.split(":", 1)[1].strip()
                        if val:
                            self.robots_disallow.append(val)
        except Exception as e:
            self._log("GET", url, None, True, None, f"robots.txt fetch failed: {e}")

    def robots_allows(self, url: str) -> bool:
        if not self.config.respect_robots or self.robots is None:
            return True
        return self.robots.can_fetch(self.config.user_agent, url)

    # ---- logging + budget ------------------------------------------------ #
    def _log(self, method, url, status, in_scope, nbytes, note, check_id=None):
        try:
            db.log_request(self.scan_id, method, url, status, in_scope, nbytes,
                           check_id, note, db_path=self.db_path)
        except Exception:
            pass

    def _bump(self) -> None:
        with self._count_lock:
            self._count += 1
            if self._count > self.config.max_requests_per_scan:
                raise RequestBudgetExceeded(
                    f"Per-scan request ceiling ({self.config.max_requests_per_scan}) "
                    "reached; aborting to stay well below DoS territory."
                )

    # ---- core request ---------------------------------------------------- #
    def request(self, method: str, url: str, *, check_id: str | None = None,
                headers: dict | None = None, note: str | None = None,
                max_bytes: int | None = None, json_body=None, data=None,
                files=None, content=None) -> Resp:
        method = method.upper()

        if method in _WRITE_METHODS and not self.config.accept_destructive_risk:
            self._log(method, url, None, True,
                      None, note or "REFUSED: write method without risk acceptance",
                      check_id)
            raise MethodNotPermitted(
                f"{method} requires the active-testing risk acknowledgment "
                "(accept_destructive_risk). The scan is read-only."
            )
        if method not in _READ_ONLY_METHODS | _WRITE_METHODS:
            raise MethodNotPermitted(f"Method {method} is not supported.")

        if not self._host_authorized(url):
            self._log(method, url, None, False, None,
                      note or "REFUSED: out of authorized scope", check_id)
            raise ScopeViolation(
                f"Refusing out-of-scope request to {url!r}. Authorized scope: "
                f"{self.scope.base_url}"
                + (f" (+{len(self.extra_allowed_hosts)} extra host(s))"
                   if self.extra_allowed_hosts else "")
            )

        self._bump()
        self._rate.wait()
        max_bytes = max_bytes or self.config.max_body_bytes
        req_headers = dict(headers or {})

        try:
            with self._client.stream(method, url, headers=req_headers,
                                     json=json_body, data=data, files=files,
                                     content=content) as r:
                chunks, total = [], 0
                if method != "HEAD":
                    for chunk in r.iter_bytes():
                        chunks.append(chunk)
                        total += len(chunk)
                        if total >= max_bytes:
                            break
                body = b"".join(chunks)
                text = body.decode(r.encoding or "utf-8", errors="replace") if method != "HEAD" else ""
                set_cookies = [("", v) for v in r.headers.get_list("set-cookie")]
                redirected = str(r.url) if str(r.url) != url else None
                self._log(method, url, r.status_code, True, total, note, check_id)
                return Resp(
                    url=url, status_code=r.status_code,
                    headers={k.lower(): v for k, v in r.headers.items()},
                    text=text, nbytes=total, cookies=set_cookies,
                    redirected_to=redirected, method=method,
                )
        except (ScopeViolation, MethodNotPermitted, RequestBudgetExceeded):
            raise
        except Exception as e:
            self._log(method, url, None, True, None,
                      f"{note or ''} error: {type(e).__name__}: {e}", check_id)
            raise

    def get(self, url: str, **kw) -> Resp:
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw) -> Resp:
        return self.request("HEAD", url, **kw)

    def post(self, url: str, **kw) -> Resp:
        return self.request("POST", url, **kw)
