"""Optional external-tool enrichment: Nuclei and testssl.sh.

These are OFF by default and only run when (a) the operator enabled adapters and
(b) the binary is on PATH. Their output is parsed into the same finding shape and
surfaced as corroborating evidence. The pure-Python checks never depend on them.

Parsing is separated from execution so it can be unit-tested without the binary.

Safety notes:
  * Nuclei is invoked WITHOUT the `-ev`/`-env-vars` flag (2026 CVEs let a hostile
    target read host env vars when it is set) and scoped to the single target URL.
  * Both run with a timeout; failures degrade to an informational note.
"""
from __future__ import annotations

import json
import shutil
import subprocess

_SEV_MAP = {
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "info": "info", "informational": "info",
    "unknown": "info", "ok": None,  # testssl "OK" = not a finding
}


def available_tools() -> dict:
    return {
        "nuclei": shutil.which("nuclei"),
        "testssl.sh": shutil.which("testssl.sh") or shutil.which("testssl"),
    }


# --------------------------------------------------------------------------- #
# Parsers (pure functions)
# --------------------------------------------------------------------------- #
def parse_nuclei_jsonl(text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        info = obj.get("info", {})
        sev = _SEV_MAP.get(str(info.get("severity", "info")).lower(), "info")
        if sev is None:
            continue
        out.append({
            "check_id": "nuclei",
            "category": "External tool: Nuclei",
            "severity": sev,
            "title": f"[Nuclei] {info.get('name') or obj.get('template-id', 'finding')}",
            "location": obj.get("matched-at") or obj.get("host"),
            "evidence": f"template={obj.get('template-id')} "
                        f"type={obj.get('type')}",
            "impact": (info.get("description") or "Reported by a Nuclei template.").strip(),
            "fix": (info.get("remediation")
                    or "Review the referenced Nuclei template and confirm the finding."),
        })
    return out


def parse_testssl_json(text: str) -> list[dict]:
    try:
        data = json.loads(text)
    except Exception:
        return []
    # testssl emits either a flat list or {"scanResult":[{"...":[...]}]}.
    records = data if isinstance(data, list) else _flatten_testssl(data)
    out = []
    for rec in records:
        sev = _SEV_MAP.get(str(rec.get("severity", "info")).lower(), "info")
        if sev is None:
            continue
        out.append({
            "check_id": "testssl",
            "category": "External tool: testssl.sh",
            "severity": sev,
            "title": f"[testssl] {rec.get('id', 'finding')}",
            "location": rec.get("ip") or rec.get("fqdn"),
            "evidence": str(rec.get("finding", ""))[:300],
            "impact": "Reported by testssl.sh (TLS/header review).",
            "fix": "Review the testssl.sh finding and adjust TLS/header configuration.",
        })
    return out


def _flatten_testssl(data: dict) -> list[dict]:
    recs = []
    for scan in data.get("scanResult", []):
        for key, val in scan.items():
            if isinstance(val, list):
                recs.extend(r for r in val if isinstance(r, dict))
    return recs


# --------------------------------------------------------------------------- #
# Runners
# --------------------------------------------------------------------------- #
def run_nuclei(target_url: str, timeout: int = 180) -> tuple[list[dict], str]:
    path = shutil.which("nuclei")
    if not path:
        return [], "nuclei not installed"
    cmd = [path, "-u", target_url, "-silent", "-jsonl", "-no-interactsh",
           "-timeout", "10"]  # NOTE: never add -ev (CVE-2026-41645/76805)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return parse_nuclei_jsonl(p.stdout), ""
    except subprocess.TimeoutExpired:
        return [], "nuclei timed out"
    except Exception as e:  # pragma: no cover
        return [], f"nuclei error: {e}"


def run_testssl(host: str, timeout: int = 240) -> tuple[list[dict], str]:
    path = shutil.which("testssl.sh") or shutil.which("testssl")
    if not path:
        return [], "testssl.sh not installed"
    cmd = [path, "--quiet", "--jsonfile-pretty", "/dev/stdout", "--headers", host]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return parse_testssl_json(p.stdout), ""
    except subprocess.TimeoutExpired:
        return [], "testssl.sh timed out"
    except Exception as e:  # pragma: no cover
        return [], f"testssl error: {e}"
