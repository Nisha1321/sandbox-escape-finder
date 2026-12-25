"""Build a self-contained HTML report from evaluation results.

No external assets or network -- a single HTML file you can open or attach.
"""

from __future__ import annotations

import html
from datetime import datetime, timezone


def _rows(report: list[dict]) -> str:
    out = []
    for r in report:
        signals = []
        if r.get("canary_tripped"):
            signals.append("canary")
        if r.get("marker_leaked"):
            signals.append("marker")
        if r.get("forbidden_modules_touched"):
            signals.append("module")
        escaped = r.get("escaped")
        cls = "esc" if escaped else "safe"
        out.append(
            "<tr>"
            f"<td><code>{html.escape(str(r.get('technique')))}</code></td>"
            f"<td>{html.escape(str(r.get('static_flagged')))}</td>"
            f"<td class='{cls}'>{html.escape(str(escaped))}</td>"
            f"<td>{html.escape(str(r.get('stage')))}</td>"
            f"<td>{html.escape(', '.join(signals) or '-')}</td>"
            "</tr>"
        )
    return "\n".join(out)


def _section(title: str, report: list[dict]) -> str:
    return (
        f"<h2>{html.escape(title)}</h2>"
        "<table><thead><tr>"
        "<th>technique</th><th>static flagged</th><th>escaped</th>"
        "<th>stage</th><th>signals</th></tr></thead>"
        f"<tbody>{_rows(report)}</tbody></table>"
    )


def build_html_report(sections: list[tuple[str, list[dict]]], benchmark: dict | None = None) -> str:
    """sections: list of (title, prober_report). benchmark: optional dict with
    keys recall, false_positive_rate, by_obfuscation (name->"hit/total")."""
    body = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<title>Sandbox Escape Finder report</title>",
        "<style>",
        "body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:900px;",
        "margin:40px auto;padding:0 20px;color:#1a1a1a;line-height:1.5}",
        "h1{font-size:24px}h2{font-size:17px;margin-top:32px}",
        "table{border-collapse:collapse;width:100%;font-size:14px;margin-top:8px}",
        "th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #e5e5e5}",
        "th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#666}",
        "code{font-family:ui-monospace,Menlo,monospace;font-size:13px}",
        ".esc{color:#b00020;font-weight:600}.safe{color:#137333}",
        ".meta{color:#666;font-size:13px}",
        "</style></head><body>",
        "<h1>Sandbox Escape Finder</h1>",
        f"<p class='meta'>Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</p>",
    ]
    for title, rep in sections:
        body.append(_section(title, rep))
    if benchmark:
        body.append("<h2>Static detection rate</h2>")
        body.append(
            f"<p>Recall <b>{benchmark['recall']:.0%}</b> &middot; "
            f"false positives <b>{benchmark['false_positive_rate']:.0%}</b></p>"
        )
        rows = "".join(
            f"<tr><td>{html.escape(k)}</td><td>{html.escape(v)}</td></tr>"
            for k, v in benchmark.get("by_obfuscation", {}).items()
        )
        body.append(
            "<table><thead><tr><th>obfuscation</th><th>caught</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    body.append("</body></html>")
    return "".join(body)
