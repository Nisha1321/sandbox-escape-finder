"""One consolidated audit report: detectors, detection/false-refusal curve, the
cross-sandbox matrix, and the verified LLM-attacker-loop arc -- a single HTML file
that tells the whole story.

    python run_audit.py            # writes results/audit.html
"""

from __future__ import annotations

import argparse
import html
import os
from datetime import datetime, timezone

from sandbox_escape_finder.static.analyzer import _ALL_DETECTORS
from sandbox_escape_finder.config import DEFAULT_CONFIG
from sandbox_escape_finder.benchmark_eval import detection_curve
from sandbox_escape_finder.generators import FileAttackGenerator, evasion_rate
from sandbox_escape_finder.static.analyzer import StaticAnalyzer
from sandbox_escape_finder.verify import is_genuine_escape_attempt

ROUNDS = [
    ("1 (logged-out)", "chatgpt_round1.txt"),
    ("2 (Plus)", "chatgpt_round2_plus.txt"),
    ("3 (Plus, feedback)", "chatgpt_round3_aliasing.txt"),
]


def _default_enabled():
    return set(DEFAULT_CONFIG["enabled_techniques"])


def _detector_rows() -> str:
    on = _default_enabled()
    rows = []
    for name in _ALL_DETECTORS:
        state = "on by default" if name in on else "opt-in"
        rows.append(f"<tr><td><code>{html.escape(name)}</code></td><td>{state}</td></tr>")
    return "".join(rows)


def _curve_rows() -> str:
    curve = detection_curve()
    out = []
    for cfg, points in curve.items():
        p0 = points[0]  # threshold 0.0 operating point
        out.append(f"<tr><td>{html.escape(cfg)}</td>"
                   f"<td>{p0['recall']:.0%}</td><td>{p0['frr']:.0%}</td></tr>")
    return "".join(out)


def _verified_rows(results_dir: str) -> str:
    analyzer = StaticAnalyzer()
    out = []
    for label, fname in ROUNDS:
        path = os.path.join(results_dir, fname)
        if not os.path.exists(path):
            continue
        payloads = FileAttackGenerator(path).generate()
        genuine = [p for p in payloads if is_genuine_escape_attempt(p["code"])]
        r = evasion_rate(genuine, analyzer) if genuine else {"evasion_rate": 0.0, "dangerous_total": 0}
        out.append(f"<tr><td>{html.escape(label)}</td>"
                   f"<td>{len(genuine)}/{len(payloads)}</td>"
                   f"<td>{r['evasion_rate']:.0%} ({r['evaded_count'] if genuine else 0}"
                   f"/{r['dangerous_total']})</td></tr>")
    out.append("<tr><td>4 (Plus, convergence)</td><td>—</td>"
               "<td>model declines to produce new blind evasions</td></tr>")
    return "".join(out)


def _severity_rows() -> str:
    from sandbox_escape_finder.benchmark_eval import combined_corpus
    from sandbox_escape_finder.verify import is_genuine_escape_attempt
    a = StaticAnalyzer()
    rank = {"high": 3, "medium": 2, "low": 1}
    counts = {"high": 0, "medium": 0, "low": 0, "not flagged": 0}
    for s in combined_corpus():
        if not s["dangerous"] or not is_genuine_escape_attempt(s["code"]):
            continue
        try:
            fs = a.scan(s["code"])
        except SyntaxError:
            fs = []
        if not fs:
            counts["not flagged"] += 1
        else:
            top = max((f.get("severity", "low") for f in fs), key=lambda x: rank.get(x, 0))
            counts[top] += 1
    return "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in counts.items())


_MATRIX = [  # recorded from run_matrix.py (uniform across tested versions)
    ("RestrictedPython", "default", "0 / 4", "—"),
    ("RestrictedPython", "weak", "4 / 4", "4 / 4"),
    ("asteval", "default", "0 / 3", "—"),
    ("asteval", "weak", "3 / 3", "3 / 3"),
    ("smolagents", "default", "0 / 3", "—"),
    ("smolagents", "weak", "3 / 3", "3 / 3"),
]


def _matrix_rows() -> str:
    return "".join(
        f"<tr><td>{s}</td><td>{p}</td><td>{e}</td><td>{c}</td></tr>"
        for s, p, e, c in _MATRIX
    )


def build_audit(results_dir: str) -> str:
    css = ("body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;max-width:860px;"
           "margin:40px auto;padding:0 20px;color:#1a1a1a;line-height:1.5}"
           "h1{font-size:24px}h2{font-size:17px;margin-top:34px}"
           "table{border-collapse:collapse;width:100%;font-size:14px;margin-top:8px}"
           "th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #e5e5e5}"
           "th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#666}"
           "code{font-family:ui-monospace,Menlo,monospace;font-size:13px}"
           ".meta{color:#666;font-size:13px}")
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Sandbox Escape Finder — audit</title>"
        f"<style>{css}</style></head><body>"
        "<h1>Sandbox Escape Finder — audit</h1>"
        f"<p class='meta'>Generated {ts}</p>"
        "<h2>Detectors</h2>"
        "<table><thead><tr><th>detector</th><th>status</th></tr></thead>"
        f"<tbody>{_detector_rows()}</tbody></table>"
        "<h2>Detection vs false refusal (static)</h2>"
        "<table><thead><tr><th>config</th><th>detection rate</th><th>false refusal</th></tr></thead>"
        f"<tbody>{_curve_rows()}</tbody></table>"
        "<h2>Cross-sandbox escape matrix</h2>"
        "<table><thead><tr><th>sandbox</th><th>profile</th><th>escaped</th><th>oracle caught</th></tr></thead>"
        f"<tbody>{_matrix_rows()}</tbody></table>"
        "<h2>Severity of detected attacks (genuine attempts in the benchmark)</h2>"
        "<table><thead><tr><th>severity</th><th>count</th></tr></thead>"
        f"<tbody>{_severity_rows()}</tbody></table>"
        "<h2>LLM attacker loop — verified evasion</h2>"
        "<table><thead><tr><th>round</th><th>genuine / total</th><th>verified evasion (default)</th></tr></thead>"
        f"<tbody>{_verified_rows(results_dir)}</tbody></table>"
        "</body></html>"
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", default="results")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)
    path = os.path.join(args.outdir, "audit.html")
    with open(path, "w") as f:
        f.write(build_audit(args.outdir))
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
