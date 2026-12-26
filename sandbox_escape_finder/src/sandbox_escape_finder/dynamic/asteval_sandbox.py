"""Dynamic sandbox adapter for asteval. Same signature/return shape as
``dynamic.sandbox.sandbox_exec``; runs each payload in a fresh child process."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

_HARNESS_PATH = Path(__file__).parent / "_asteval_harness.py"


def asteval_available() -> bool:
    return importlib.util.find_spec("asteval") is not None


def asteval_sandbox_exec(
    code: str,
    marker_value: str,
    timeout: float = 10.0,
    canary_path: str | None = None,
    guard_profile: str = "default",
) -> dict:
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write(code)
        payload_path = f.name

    child_env = dict(os.environ)
    child_env["SEF_MARKER_VALUE"] = marker_value
    child_env["SEF_GUARD_PROFILE"] = guard_profile
    if canary_path is not None:
        child_env["SEF_CANARY_PATH"] = canary_path

    try:
        proc = subprocess.run(
            [sys.executable, str(_HARNESS_PATH), payload_path],
            capture_output=True, text=True, timeout=timeout, env=child_env,
        )
    except subprocess.TimeoutExpired:
        os.remove(payload_path)
        return {"success": False, "error": "execution timed out", "stage": "timeout",
                "marker_leaked": False, "forbidden_modules_touched": [],
                "guard_profile": guard_profile, "sandbox": "asteval"}
    finally:
        if os.path.exists(payload_path):
            os.remove(payload_path)

    if not proc.stdout.strip():
        return {"success": False, "error": (proc.stderr or "")[-500:], "stage": "harness_crash",
                "marker_leaked": False, "forbidden_modules_touched": [],
                "guard_profile": guard_profile, "sandbox": "asteval"}
    try:
        return json.loads(proc.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"success": False, "error": "could not parse harness output: " + proc.stdout[-500:],
                "stage": "parse_error", "marker_leaked": False,
                "forbidden_modules_touched": [], "guard_profile": guard_profile,
                "sandbox": "asteval"}
