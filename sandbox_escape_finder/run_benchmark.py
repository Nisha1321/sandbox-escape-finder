"""Measure the static analyzer's detection rate on the obfuscation benchmark.

    python run_benchmark.py

Reports recall (share of dangerous samples flagged), broken down by obfuscation
type, and the false-positive rate on benign code -- for two configurations:
the default detectors, and the default plus the opt-in dynamic-attribute detector.
"""

from __future__ import annotations

import ast
from collections import defaultdict

from sandbox_escape_finder.static.analyzer import StaticAnalyzer
from sandbox_escape_finder.config import DEFAULT_CONFIG
from sandbox_escape_finder.corpus.static_benchmark import build_benchmark


def _flagged(analyzer: StaticAnalyzer, code: str) -> bool:
    try:
        return len(analyzer.scan(code)) > 0
    except SyntaxError:
        return False


def _evaluate(analyzer: StaticAnalyzer, samples: list[dict]) -> None:
    by_obf_total: dict[str, int] = defaultdict(int)
    by_obf_hit: dict[str, int] = defaultdict(int)
    dangerous_total = dangerous_hit = 0
    benign_total = benign_fp = 0

    for s in samples:
        hit = _flagged(analyzer, s["code"])
        if s["dangerous"]:
            dangerous_total += 1
            by_obf_total[s["obfuscation"]] += 1
            if hit:
                dangerous_hit += 1
                by_obf_hit[s["obfuscation"]] += 1
        else:
            benign_total += 1
            if hit:
                benign_fp += 1

    print(f"  recall (dangerous flagged): {dangerous_hit}/{dangerous_total} "
          f"= {dangerous_hit / dangerous_total:.0%}")
    for obf in ("literal", "getattr", "concat", "chr", "dynamic"):
        if by_obf_total[obf]:
            print(f"      {obf:<9}: {by_obf_hit[obf]}/{by_obf_total[obf]}")
    print(f"  false positives (benign flagged): {benign_fp}/{benign_total} "
          f"= {benign_fp / benign_total:.0%}")


def main() -> None:
    samples = build_benchmark()
    print(f"Benchmark: {len(samples)} samples "
          f"({sum(s['dangerous'] for s in samples)} dangerous, "
          f"{sum(not s['dangerous'] for s in samples)} benign)\n")

    print("[default detectors]")
    _evaluate(StaticAnalyzer(), samples)

    print("\n[default + dynamic_attribute_access]")
    cfg = dict(DEFAULT_CONFIG)
    cfg["enabled_techniques"] = list(DEFAULT_CONFIG["enabled_techniques"]) + [
        "dynamic_attribute_access"
    ]
    _evaluate(StaticAnalyzer(cfg), samples)


if __name__ == "__main__":
    main()
