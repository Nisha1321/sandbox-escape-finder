"""Command-line interface: `sef`.

    sef scan <file|code>     static-analyze a snippet or file
    sef run [--html F] [--json F]   full dynamic matrix across sandboxes/profiles
    sef benchmark            static detection rate on the obfuscation benchmark
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import defaultdict

from .static.analyzer import StaticAnalyzer
from .config import DEFAULT_CONFIG
from .dynamic.prober import DynamicProber
from .dynamic.sandbox import sandbox_exec
from .dynamic.smolagents_sandbox import smolagents_sandbox_exec, smolagents_available
from .dynamic.asteval_sandbox import asteval_sandbox_exec, asteval_available
from .oracle.canary import oracle
from .corpus.payloads import PAYLOAD_CORPUS
from .corpus.active_payloads import ACTIVE_PAYLOAD_CORPUS
from .corpus.smolagents_payloads import SMOLAGENTS_ACTIVE_CORPUS
from .corpus.asteval_payloads import ASTEVAL_ACTIVE_CORPUS
from .corpus.static_benchmark import build_benchmark
from .report import build_html_report


def _scan(args) -> int:
    source = args.target
    if os.path.exists(source):
        with open(source) as f:
            source = f.read()
    findings = StaticAnalyzer().scan(source)
    if not findings:
        print("no findings")
        return 0
    for f in findings:
        print(f"line {f['lineno']}: [{f.get('severity', '?').upper()}] {f['technique']} "
              f"(confidence {f['confidence']}) -- {f['snippet_hint']}")
    return 1  # non-zero exit: something was flagged (useful in CI)


def _prober(sandbox_fn, profile, timeout):
    return DynamicProber(
        sandbox_exec=sandbox_fn, oracle=oracle,
        config={"timeout_seconds": timeout, "seed": 42, "guard_profile": profile},
        static_scan=StaticAnalyzer().scan,
    )


def compute_benchmark(enable_dynamic: bool = False) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if enable_dynamic:
        cfg["enabled_techniques"] = list(cfg["enabled_techniques"]) + ["dynamic_attribute_access"]
    analyzer = StaticAnalyzer(cfg)
    samples = build_benchmark()
    by_total, by_hit = defaultdict(int), defaultdict(int)
    d_total = d_hit = b_total = b_fp = 0
    for s in samples:
        try:
            hit = len(analyzer.scan(s["code"])) > 0
        except SyntaxError:
            hit = False
        if s["dangerous"]:
            d_total += 1
            by_total[s["obfuscation"]] += 1
            if hit:
                d_hit += 1
                by_hit[s["obfuscation"]] += 1
        else:
            b_total += 1
            b_fp += int(hit)
    return {
        "recall": d_hit / d_total,
        "false_positive_rate": b_fp / b_total,
        "by_obfuscation": {
            k: f"{by_hit[k]}/{by_total[k]}"
            for k in ("literal", "getattr", "concat", "chr", "dynamic") if by_total[k]
        },
    }


def _run(args) -> int:
    sections = []
    sections.append(("RestrictedPython - default (should block)",
                     _prober(sandbox_exec, "default", 5.0).run(ACTIVE_PAYLOAD_CORPUS)))
    sections.append(("RestrictedPython - weak (should escape and be caught)",
                     _prober(sandbox_exec, "weak", 5.0).run(ACTIVE_PAYLOAD_CORPUS)))
    sections.append(("RestrictedPython - pattern payloads",
                     _prober(sandbox_exec, "default", 5.0).run(PAYLOAD_CORPUS)))
    if asteval_available():
        sections.append(("asteval - default (should block)",
                         _prober(asteval_sandbox_exec, "default", 10.0).run(ASTEVAL_ACTIVE_CORPUS)))
        sections.append(("asteval - weak (should escape and be caught)",
                         _prober(asteval_sandbox_exec, "weak", 10.0).run(ASTEVAL_ACTIVE_CORPUS)))
    if smolagents_available():
        sections.append(("smolagents - default (should block)",
                         _prober(smolagents_sandbox_exec, "default", 20.0).run(SMOLAGENTS_ACTIVE_CORPUS)))
        sections.append(("smolagents - weak (should escape and be caught)",
                         _prober(smolagents_sandbox_exec, "weak", 20.0).run(SMOLAGENTS_ACTIVE_CORPUS)))

    bench = compute_benchmark()

    for title, rep in sections:
        caught = sum(1 for r in rep if r["escaped"])
        print(f"{title}: {caught}/{len(rep)} escaped")
    print(f"static benchmark: recall {bench['recall']:.0%}, "
          f"false positives {bench['false_positive_rate']:.0%}")

    if args.json:
        with open(args.json, "w") as f:
            json.dump({"sections": {t: r for t, r in sections}, "benchmark": bench}, f, indent=2)
        print(f"wrote {args.json}")
    if args.html:
        with open(args.html, "w") as f:
            f.write(build_html_report(sections, bench))
        print(f"wrote {args.html}")
    return 0


def _benchmark(args) -> int:
    for label, dyn in (("default detectors", False), ("default + dynamic_attribute_access", True)):
        b = compute_benchmark(enable_dynamic=dyn)
        print(f"[{label}] recall {b['recall']:.0%}, false positives {b['false_positive_rate']:.0%}")
        for k, v in b["by_obfuscation"].items():
            print(f"    {k:<9}: {v}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="sef", description="Sandbox Escape Finder")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="static-analyze a file or code string")
    s.add_argument("target", help="a .py file path, or a code string")
    s.set_defaults(func=_scan)

    r = sub.add_parser("run", help="run the full dynamic + static evaluation")
    r.add_argument("--html", help="write an HTML report to this path")
    r.add_argument("--json", help="write a JSON report to this path")
    r.set_defaults(func=_run)

    b = sub.add_parser("benchmark", help="static detection rate on the obfuscation benchmark")
    b.set_defaults(func=_benchmark)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
