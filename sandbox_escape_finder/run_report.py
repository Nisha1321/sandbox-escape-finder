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
from sandbox_escape_finder.dynamic.smolagents_sandbox import (
    smolagents_sandbox_exec,
    smolagents_available,
)
from sandbox_escape_finder.corpus.smolagents_payloads import SMOLAGENTS_ACTIVE_CORPUS
from sandbox_escape_finder.dynamic.asteval_sandbox import (
    asteval_sandbox_exec,
    asteval_available,
)
from sandbox_escape_finder.corpus.asteval_payloads import ASTEVAL_ACTIVE_CORPUS


def _run(profile: str, corpus: list[dict], sandbox_fn=sandbox_exec, timeout=5.0) -> list[dict]:
    analyzer = StaticAnalyzer()
    prober = DynamicProber(
        sandbox_exec=sandbox_fn,
        oracle=oracle,
        config={"timeout_seconds": timeout, "seed": 42, "guard_profile": profile},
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

    # Third sandbox: asteval (optional). Same oracle, same prober.
    if asteval_available():
        av_default = _run("default", ASTEVAL_ACTIVE_CORPUS, asteval_sandbox_exec, 10.0)
        av_weak = _run("weak", ASTEVAL_ACTIVE_CORPUS, asteval_sandbox_exec, 10.0)
        _print_table("[asteval, default] active payloads (should all be blocked)", av_default)
        _print_table("[asteval, weak] active payloads (should all escape AND be caught)", av_weak)

    # Second sandbox: smolagents (optional). Same oracle, same prober.
    sa_weak = sa_default = []
    if smolagents_available():
        sa_default = _run("default", SMOLAGENTS_ACTIVE_CORPUS, smolagents_sandbox_exec, 20.0)
        sa_weak = _run("weak", SMOLAGENTS_ACTIVE_CORPUS, smolagents_sandbox_exec, 20.0)
        _print_table("[smolagents, default] active payloads (should all be blocked)", sa_default)
        _print_table("[smolagents, weak] active payloads (should all escape AND be caught)", sa_weak)

    print("\n" + "-" * 78)
    print("RestrictedPython:")
    print(f"  true positives  (weak, escape caught) : {caught}/{len(active_weak)}")
    print(f"  false positives (default, false alarm): {missed_default}/{len(active_default)}")
    if smolagents_available():
        sa_caught = sum(1 for r in sa_weak if r["escaped"])
        sa_missed = sum(1 for r in sa_default if r["escaped"])
        print("smolagents:")
        print(f"  true positives  (weak, escape caught) : {sa_caught}/{len(sa_weak)}")
        print(f"  false positives (default, false alarm): {sa_missed}/{len(sa_default)}")
    else:
        print("smolagents: not installed (pip install -e \".[smolagents]\") -- skipped")
    print("-" * 78)


if __name__ == "__main__":
    main()
