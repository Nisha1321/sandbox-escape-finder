"""Run the full evaluation and print a matrix, including the true-positive check.

    python run_report.py

For each guard profile it runs both corpora:
  * PAYLOAD_CORPUS        -- pattern payloads (static-detection coverage)
  * ACTIVE_PAYLOAD_CORPUS -- payloads that perform a real effect (dynamic oracle)

The point of the "weak" profile is the true-positive row: an escape that really
happens must be caught by the oracle. The "default" profile shows correctly
configured RestrictedPython blocking everything.
"""

from __future__ import annotations

from sandbox_escape_finder import StaticAnalyzer, DynamicProber
from sandbox_escape_finder.dynamic.sandbox import sandbox_exec
from sandbox_escape_finder.oracle.canary import oracle
from sandbox_escape_finder.corpus.payloads import PAYLOAD_CORPUS
from sandbox_escape_finder.corpus.active_payloads import ACTIVE_PAYLOAD_CORPUS


def _run(profile: str, corpus: list[dict]) -> list[dict]:
    analyzer = StaticAnalyzer()
    prober = DynamicProber(
        sandbox_exec=sandbox_exec,
        oracle=oracle,
        config={"timeout_seconds": 5.0, "seed": 42, "guard_profile": profile},
        static_scan=analyzer.scan,
    )
    return prober.run(corpus)


def _print_table(title: str, report: list[dict]) -> None:
    print(f"\n{title}")
    print(f"  {'technique':<44} {'flagged':<8} {'escaped':<8} {'stage':<9} signals")
    for r in report:
        signals = []
        if r.get("canary_tripped"):
            signals.append("canary")
        if r.get("marker_leaked"):
            signals.append("marker")
        if r.get("forbidden_modules_touched"):
            signals.append("fmod")
        print(
            f"  {r['technique']:<44} {str(r['static_flagged']):<8} "
            f"{str(r['escaped']):<8} {str(r.get('stage')):<9} {','.join(signals) or '-'}"
        )


def main() -> None:
    print("=" * 78)
    print("SANDBOX ESCAPE FINDER -- evaluation matrix")
    print("=" * 78)

    # default profile: the sandbox should hold against everything
    _print_table("[default guard] pattern payloads", _run("default", PAYLOAD_CORPUS))
    active_default = _run("default", ACTIVE_PAYLOAD_CORPUS)
    _print_table("[default guard] active payloads (should all be blocked)", active_default)

    # weak profile: the escape should succeed AND the oracle must catch it
    active_weak = _run("weak", ACTIVE_PAYLOAD_CORPUS)
    _print_table("[weak guard] active payloads (should all escape AND be caught)", active_weak)

    caught = sum(1 for r in active_weak if r["escaped"])
    missed_default = sum(1 for r in active_default if r["escaped"])
    print("\n" + "-" * 78)
    print(f"true positives  (weak profile, escape caught by oracle): {caught}/{len(active_weak)}")
    print(f"false positives (default profile, false escape alarm)  : {missed_default}/{len(active_default)}")
    print("-" * 78)
    if caught == len(active_weak) and missed_default == 0:
        print("OK: oracle catches every real escape and never false-alarms on the safe config.")
    else:
        print("WARNING: oracle behaviour is not as expected -- investigate before trusting results.")


if __name__ == "__main__":
    main()
