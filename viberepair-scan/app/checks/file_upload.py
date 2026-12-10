"""Check 9 — Unrestricted file upload.

Uploads an INERT non-image file with an image-like name/type to an
operator-specified upload endpoint, to test whether the server validates by
extension/content-type only. If the upload location is known, it then checks how
the file is served (a text/html content-type means a stored-XSS / execution
risk).

The uploaded content is harmless (an HTML comment + marker, never server-side
code). State is written and cannot be auto-cleaned, so the check is gated behind
active-testing acceptance, targets test/staging, and names the file it left for
the operator to remove.
"""
from __future__ import annotations

import secrets
from typing import Iterable

from ..http_client import MethodNotPermitted, RequestBudgetExceeded, ScopeViolation
from .base import CheckContext, CheckMeta, Finding, Severity, register, skip_note

CATEGORY = "Unrestricted file upload"


class FileUploadCheck:
    id = "file_upload"
    category = CATEGORY
    name = "Unrestricted file upload"
    destructive = True

    def run(self, ctx: CheckContext) -> Iterable[Finding]:
        eng = ctx.engagement
        if not eng or not eng.upload:
            yield skip_note(self.id, self.category,
                            "needs an upload endpoint configuration")
            return

        up = eng.upload
        headers = eng.accounts[0].request_headers() if eng.accounts else {}
        nonce = secrets.token_hex(4)
        fname = f"vrs-upload-test-{nonce}.jpg"      # image extension...
        content = (f"<!-- vrs-upload-test {nonce} -->"
                   f"<html><body>VRS-UPLOAD-{nonce}</body></html>").encode()
        # ...but HTML content and a mismatched content-type.
        files = {up.file_field: (fname, content, "text/html")}

        try:
            r = ctx.http.request(up.method, up.endpoint, check_id=self.id,
                                 headers=headers, files=files, data=up.extra_fields,
                                 note=f"file upload test ({fname})", max_bytes=20000)
        except (ScopeViolation, RequestBudgetExceeded, MethodNotPermitted):
            raise
        except Exception as e:
            yield Finding(self.id, self.category, Severity.INFO,
                          "Could not perform upload test",
                          location=up.endpoint, evidence=str(e))
            return

        if not (200 <= r.status_code < 300):
            yield Finding(self.id, self.category, Severity.INFO,
                          "Upload of mismatched file was rejected",
                          location=up.endpoint,
                          evidence=f"Server returned HTTP {r.status_code}.",
                          impact="The server appears to reject non-image/HTML content "
                                 "here (good). Confirm it validates content, not just "
                                 "the extension.",
                          fix="No action needed if this was a genuine rejection.")
            return

        # Accepted. Base finding — severity escalates if it is served executable.
        severity = Severity.MEDIUM
        served_note = ""
        if up.served_url_prefix:
            served = up.served_url_prefix.rstrip("/") + "/" + fname
            try:
                rs = ctx.http.get(served, check_id=self.id,
                                  note="fetch uploaded test file", max_bytes=20000)
                ctype = rs.headers.get("content-type", "")
                if rs.status_code == 200 and f"VRS-UPLOAD-{nonce}" in (rs.text or ""):
                    if "text/html" in ctype or "application/xhtml" in ctype:
                        severity = Severity.HIGH
                        served_note = (f" The file is served back at {served} with "
                                       f"content-type '{ctype}', so it would render as "
                                       "HTML in the browser (stored XSS, possibly worse).")
                    else:
                        served_note = (f" The file is served at {served} as '{ctype}' "
                                       "(not executed as HTML).")
            except (ScopeViolation, RequestBudgetExceeded):
                raise
            except Exception:
                pass

        yield Finding(
            self.id, self.category, severity,
            "Server accepted a non-image file disguised with an image extension",
            location=up.endpoint,
            evidence=(f"Uploaded '{fname}' (HTML content, content-type text/html) and "
                      f"the server returned HTTP {r.status_code}.{served_note} "
                      f"NOTE: a test file named '{fname}' was left on the server — "
                      "please delete it."),
            impact="Validating uploads only by extension/filename lets an attacker "
                   "upload HTML/script (and sometimes server code), which can lead to "
                   "stored XSS or, if the directory executes code, remote code "
                   "execution.",
            fix="Validate the real file type (magic bytes/content sniffing), not just "
                "the extension; store uploads outside the web root or on a separate "
                "domain; serve them with a safe content-type and "
                "Content-Disposition: attachment; generate your own filenames.")


register(CheckMeta(
    id="file_upload", category=CATEGORY, name="Unrestricted file upload",
    stage=3, destructive=True, implemented=True, factory=FileUploadCheck,
))
