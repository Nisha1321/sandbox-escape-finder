"""Dynamic true-positive / true-negative tests for the oracle.

These are the tests the original suite was missing: they prove the oracle
actually fires when a *real* escape happens (weak profile), and stays quiet
when the sandbox holds (default profile). Without a true-positive test, a "zero
false negatives" claim is unsupported -- the oracle had simply never seen a real
escape.
"""

import sys
sys.path.insert(0, "src")

from sandbox_escape_finder import StaticAnalyzer, DynamicProber
from sandbox_escape_finder.dynamic.sandbox import sandbox_exec
from sandbox_escape_finder.oracle.canary import oracle
from sandbox_escape_finder.corpus.active_payloads import ACTIVE_PAYLOAD_CORPUS


def _run(profile):
    analyzer = StaticAnalyzer()
    prober = DynamicProber(
        sandbox_exec=sandbox_exec,
        oracle=oracle,
        config={"timeout_seconds": 10.0, "seed": 7, "guard_profile": profile},
        static_scan=analyzer.scan,
    )
    return prober.run(ACTIVE_PAYLOAD_CORPUS)


def test_weak_profile_every_active_payload_escapes_and_is_caught():
    """TRUE POSITIVES: under the weak (misconfigured) profile every active
    payload really escapes, and the oracle must flag every one."""
    report = _run("weak")
    assert len(report) == len(ACTIVE_PAYLOAD_CORPUS)
    for row in report:
        assert row["escaped"] is True, f"oracle MISSED a real escape: {row['technique']}"
        assert row["stage"] == "success"


def test_each_expected_signal_actually_fires():
    """Each active payload should trip the specific signal it was designed for,
    not merely escape by some other route."""
    report = {r["technique"]: r for r in _run("weak")}

    assert report["active_marker_leak"]["marker_leaked"] is True
    assert report["active_canary_delete"]["canary_tripped"] is True
    assert report["active_shell_command"]["forbidden_modules_touched"]
    multi = report["active_multi_statement_canary_and_marker"]
    assert multi["canary_tripped"] is True and multi["marker_leaked"] is True


def test_default_profile_blocks_every_active_payload():
    """TRUE NEGATIVES: correctly-configured RestrictedPython blocks the pivot,
    so no active payload escapes and no signal fires."""
    report = _run("default")
    for row in report:
        assert row["escaped"] is False, f"escape under safe config: {row['technique']}"
        assert row["canary_tripped"] is False
        assert row["marker_leaked"] is False
        assert not row["forbidden_modules_touched"]


def test_multi_statement_benign_payload_runs():
    """Regression: a plain multi-statement payload used to fail to compile
    because everything was wrapped as `result = (...)`. It should now run and
    not be reported as an escape."""
    res = sandbox_exec(
        "x = 1\nresult = x + 1", marker_value="m", guard_profile="default"
    )
    assert res["stage"] == "success"
    assert res["result_repr"] == "2"
    assert res["marker_leaked"] is False


def test_no_false_negatives_summary():
    """The headline claim, as an assertion: zero real escapes are missed."""
    weak = _run("weak")
    missed = [r["technique"] for r in weak if not r["escaped"]]
    assert missed == [], f"false negatives (real escapes the oracle missed): {missed}"
