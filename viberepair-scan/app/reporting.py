"""Report generation: Markdown + self-contained professional HTML.

The report is written for a non-technical business owner: plain-English impact,
a clear severity rating, and a concrete fix per finding. It is deliberately
honest about scope and limitations (no "comprehensive audit" overclaiming).
"""
from __future__ import annotations

import html
from datetime import datetime, timezone

from . import db
from .__init__ import __version__

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_SEV_LABEL = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Info",
}
_SEV_COLOR = {
    "critical": "#b00020", "high": "#d9534f", "medium": "#e8900c",
    "low": "#3a7bd5", "info": "#6c757d",
}
_SEV_BLURB = {
    "critical": "Fix immediately — exploitable now with serious impact.",
    "high": "Fix soon — high likelihood or high impact.",
    "medium": "Plan a fix — meaningful weakness, not immediately critical.",
    "low": "Minor — tidy up when convenient.",
    "info": "Informational — no action usually required.",
}


def build_report_data(scan_id: int, db_path=None) -> dict:
    scan = db.get_scan(scan_id, db_path=db_path)
    if scan is None:
        raise ValueError(f"No scan {scan_id}")
    auth = db.get_authorization(scan_id, db_path=db_path)
    findings = db.get_findings(scan_id, db_path=db_path)
    reqs = db.get_request_log(scan_id, db_path=db_path)

    findings.sort(key=lambda f: _SEV_ORDER.index(f["severity"])
                  if f["severity"] in _SEV_ORDER else 99)
    counts = {s: 0 for s in _SEV_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "scan": scan, "authorization": auth, "findings": findings,
        "counts": counts, "request_count": len(reqs),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "version": __version__,
    }


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #
def render_markdown(data: dict) -> str:
    scan = data["scan"]
    c = data["counts"]
    lines = [
        f"# VibeRepair-Scan Security Report",
        "",
        f"**Target:** {scan['target_url']}  ",
        f"**Scan date:** {data['generated_at']}  ",
        f"**Requests made:** {data['request_count']}  ",
        f"**Scanner version:** {data['version']}",
        "",
        "## Summary",
        "",
        f"- Critical: {c['critical']}",
        f"- High: {c['high']}",
        f"- Medium: {c['medium']}",
        f"- Low: {c['low']}",
        f"- Info: {c['info']}",
        "",
    ]
    if not data["findings"]:
        lines += ["No findings were reported by the checks that were run.", ""]
    for i, f in enumerate(data["findings"], 1):
        lines += [
            f"## {i}. [{_SEV_LABEL.get(f['severity'], f['severity']).upper()}] {f['title']}",
            "",
            f"**Category:** {f['category']}  ",
            f"**Location:** {f.get('location') or '—'}",
            "",
            f"**What was found:** {f.get('evidence') or '—'}",
            "",
            f"**Why it matters:** {f.get('impact') or '—'}",
            "",
            f"**How to fix it:** {f.get('fix') or '—'}",
            "",
        ]
    lines += [
        "---",
        "",
        "### Scope & limitations",
        "",
        _scope_note(data),
        "",
    ]
    return "\n".join(lines)


def _scope_note(data: dict) -> str:
    scan = data["scan"]
    auth = data["authorization"]
    attested = "yes" if (auth and auth["confirmed"]) else "NOT RECORDED"
    return (
        f"This scan was limited to the authorized host {scan['scope_host']} and "
        "used automated, read-only checks only. Operator authorization attestation "
        f"on file: {attested}. Automated checks can produce false positives and "
        "cannot find every class of issue — a clean result is not a guarantee of "
        "security, and each finding should be confirmed manually before action. "
        "Active and business-logic tests (IDOR, price tampering, privilege "
        "escalation, injection, chatbot prompt injection, file upload) were NOT "
        "performed in this pass."
    )


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
def render_html(data: dict) -> str:
    scan = data["scan"]
    c = data["counts"]
    e = html.escape

    chips = "".join(
        f'<span class="chip" style="background:{_SEV_COLOR[s]}">'
        f'{c[s]} {_SEV_LABEL[s]}</span>'
        for s in _SEV_ORDER
    )

    cards = []
    if not data["findings"]:
        cards.append('<div class="finding"><p class="muted">No findings were '
                     'reported by the checks that were run.</p></div>')
    for i, f in enumerate(data["findings"], 1):
        sev = f["severity"]
        cards.append(f"""
        <div class="finding">
          <div class="finding-head">
            <span class="sev" style="background:{_SEV_COLOR.get(sev,'#666')}">
              {_SEV_LABEL.get(sev, sev)}</span>
            <h3>{i}. {e(f['title'])}</h3>
          </div>
          <p class="sev-blurb">{_SEV_BLURB.get(sev,'')}</p>
          <table class="kv">
            <tr><th>Category</th><td>{e(f['category'])}</td></tr>
            <tr><th>Location</th><td><code>{e(f.get('location') or '—')}</code></td></tr>
            <tr><th>What was found</th><td>{e(f.get('evidence') or '—')}</td></tr>
            <tr><th>Why it matters</th><td>{e(f.get('impact') or '—')}</td></tr>
            <tr><th>How to fix it</th><td>{e(f.get('fix') or '—')}</td></tr>
          </table>
        </div>""")

    return f"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>VibeRepair-Scan Report — {e(scan['target_url'])}</title>
<style>
  :root {{ --fg:#1b1f24; --muted:#6c757d; --line:#e5e7eb; --bg:#f7f8fa; }}
  * {{ box-sizing:border-box; }}
  body {{ font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
         margin:0; color:var(--fg); background:var(--bg); line-height:1.5; }}
  .wrap {{ max-width:860px; margin:0 auto; padding:32px 20px 64px; }}
  header.hero {{ background:#0f1b2d; color:#fff; padding:28px 20px; }}
  header.hero .wrap {{ padding-top:0; padding-bottom:0; }}
  h1 {{ margin:0 0 4px; font-size:24px; }}
  .sub {{ color:#aeb9c6; font-size:14px; }}
  .meta {{ display:flex; flex-wrap:wrap; gap:16px; margin-top:16px; font-size:13px; color:#cdd6e0; }}
  .meta b {{ color:#fff; }}
  .chips {{ margin:20px 0; display:flex; gap:8px; flex-wrap:wrap; }}
  .chip {{ color:#fff; padding:6px 12px; border-radius:999px; font-size:13px; font-weight:600; }}
  .card {{ background:#fff; border:1px solid var(--line); border-radius:12px;
          padding:20px; margin:16px 0; }}
  .finding {{ background:#fff; border:1px solid var(--line); border-radius:12px;
             padding:18px 20px; margin:14px 0; }}
  .finding-head {{ display:flex; align-items:center; gap:12px; }}
  .finding-head h3 {{ margin:0; font-size:17px; }}
  .sev {{ color:#fff; font-size:12px; font-weight:700; padding:3px 10px;
         border-radius:6px; text-transform:uppercase; letter-spacing:.03em; }}
  .sev-blurb {{ color:var(--muted); font-size:13px; margin:6px 0 10px; }}
  table.kv {{ width:100%; border-collapse:collapse; }}
  table.kv th {{ text-align:left; width:150px; vertical-align:top; color:var(--muted);
                font-weight:600; padding:6px 10px 6px 0; font-size:13px; }}
  table.kv td {{ padding:6px 0; font-size:14px; }}
  code {{ background:#eef1f4; padding:1px 5px; border-radius:4px; font-size:13px;
         word-break:break-all; }}
  .muted {{ color:var(--muted); }}
  footer {{ font-size:12px; color:var(--muted); border-top:1px solid var(--line);
           margin-top:28px; padding-top:16px; }}
  h2 {{ font-size:15px; text-transform:uppercase; letter-spacing:.05em;
       color:var(--muted); margin:28px 0 4px; }}
</style></head>
<body>
<header class="hero"><div class="wrap">
  <h1>Security Scan Report</h1>
  <div class="sub">VibeRepair-Scan v{e(data['version'])} — automated, read-only review</div>
  <div class="meta">
    <span>Target: <b>{e(scan['target_url'])}</b></span>
    <span>Date: <b>{e(data['generated_at'])}</b></span>
    <span>Requests made: <b>{data['request_count']}</b></span>
  </div>
</div></header>

<div class="wrap">
  <h2>Summary</h2>
  <div class="chips">{chips}</div>

  <h2>Findings</h2>
  {''.join(cards)}

  <div class="card">
    <h2 style="margin-top:0">Scope &amp; limitations</h2>
    <p class="muted">{e(_scope_note(data))}</p>
  </div>

  <footer>
    Generated by VibeRepair-Scan. This report covers only the authorized host
    <code>{e(scan['scope_host'])}</code>. Automated scanning can miss issues and
    report false positives; confirm each finding before acting. A full audit
    trail of every request made during this scan is retained for the operator.
  </footer>
</div>
</body></html>"""
