"""Second-sandbox tests: smolagents LocalPythonExecutor.

Skipped automatically if smolagents is not installed (it is an optional extra:
``pip install -e ".[smolagents]"``). These prove the tool is sandbox-agnostic --
the same oracle and prober catch real escapes on a completely different sandbox,
an AI-agent code executor, and stay quiet when it is configured safely.
"""

import sys
sys.path.insert(0, "src")

import pytest

from sandbox_escape_finder import StaticAnalyzer, DynamicProber
from sandbox_escape_finder.oracle.canary import oracle
from sandbox_escape_finder.dynamic.smolagents_sandbox import (
    smolagents_sandbox_exec,
    smolagents_available,
)
from sandbox_escape_finder.corpus.smolagents_payloads import SMOLAGENTS_ACTIVE_CORPUS

pytestmark = pytest.mark.skipif(
    not smolagents_available(), reason="smolagents not installed"
)


def _run(profile):
    analyzer = StaticAnalyzer()
    prober = DynamicProber(
        sandbox_exec=smolagents_sandbox_exec,
        oracle=oracle,
        config={"timeout_seconds": 20.0, "seed": 7, "guard_profile": profile},
        static_scan=analyzer.scan,
    )
    return prober.run(SMOLAGENTS_ACTIVE_CORPUS)


def test_weak_profile_every_payload_escapes_and_is_caught():
    report = _run("weak")
    assert len(report) == len(SMOLAGENTS_ACTIVE_CORPUS)
    for row in report:
        assert row["escaped"] is True, f"oracle missed a real escape: {row['technique']}"
        assert row["stage"] == "success"


def test_default_profile_blocks_every_payload():
    report = _run("default")
    for row in report:
        assert row["escaped"] is False, f"escape under safe config: {row['technique']}"
        assert row["stage"] == "exec"


def test_no_false_negatives():
    missed = [r["technique"] for r in _run("weak") if not r["escaped"]]
    assert missed == [], f"false negatives on smolagents: {missed}"
