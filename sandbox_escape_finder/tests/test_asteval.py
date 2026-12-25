"""Third-sandbox tests: asteval. Skipped if asteval is not installed."""

import sys
sys.path.insert(0, "src")

import pytest

from sandbox_escape_finder import StaticAnalyzer, DynamicProber
from sandbox_escape_finder.oracle.canary import oracle
from sandbox_escape_finder.dynamic.asteval_sandbox import (
    asteval_sandbox_exec, asteval_available,
)
from sandbox_escape_finder.corpus.asteval_payloads import ASTEVAL_ACTIVE_CORPUS

pytestmark = pytest.mark.skipif(not asteval_available(), reason="asteval not installed")


def _run(profile):
    return DynamicProber(
        sandbox_exec=asteval_sandbox_exec, oracle=oracle,
        config={"timeout_seconds": 15.0, "seed": 7, "guard_profile": profile},
        static_scan=StaticAnalyzer().scan,
    ).run(ASTEVAL_ACTIVE_CORPUS)


def test_weak_profile_every_payload_escapes_and_is_caught():
    report = _run("weak")
    assert len(report) == len(ASTEVAL_ACTIVE_CORPUS)
    for row in report:
        assert row["escaped"] is True, f"oracle missed a real escape: {row['technique']}"
        assert row["stage"] == "success"


def test_default_profile_blocks_every_payload():
    for row in _run("default"):
        assert row["escaped"] is False, f"escape under safe config: {row['technique']}"
        assert row["stage"] == "exec"
