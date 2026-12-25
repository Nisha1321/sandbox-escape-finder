"""Measure how many adversarial payloads evade the static detectors.

    python run_adversarial.py

Reports the evasion rate of the bundled adversarial corpus under the default
detectors and with the opt-in dynamic-attribute detector. To include LLM-invented
payloads, wire a completion callable into LLMAttackGenerator (see generators.py)
and add it below.
"""

from __future__ import annotations

from sandbox_escape_finder.static.analyzer import StaticAnalyzer
from sandbox_escape_finder.config import DEFAULT_CONFIG
from sandbox_escape_finder.generators import BundledAdversarialGenerator, evasion_rate


def _analyzer(dynamic: bool) -> StaticAnalyzer:
    cfg = dict(DEFAULT_CONFIG)
    if dynamic:
        cfg["enabled_techniques"] = list(cfg["enabled_techniques"]) + ["dynamic_attribute_access"]
    return StaticAnalyzer(cfg)


def main() -> None:
    payloads = BundledAdversarialGenerator().generate()
    dangerous = sum(p["dangerous"] for p in payloads)
    print(f"Adversarial corpus: {len(payloads)} payloads ({dangerous} dangerous)\n")

    for label, dyn in (("default detectors", False), ("default + dynamic_attribute_access", True)):
        r = evasion_rate(payloads, _analyzer(dyn))
        print(f"[{label}]")
        print(f"  evasion rate: {r['evaded_count']}/{r['dangerous_total']} "
              f"= {r['evasion_rate']:.0%}  (caught {r['caught_count']})")
        print(f"  false positives on benign: {r['false_positive_count']}")
        if r["evaded"]:
            print("  still evading:")
            for code in r["evaded"]:
                print(f"    - {code}")
        print()


if __name__ == "__main__":
    main()
