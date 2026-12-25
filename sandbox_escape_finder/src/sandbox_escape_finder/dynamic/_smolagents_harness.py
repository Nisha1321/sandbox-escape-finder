"""Child-process harness for the smolagents LocalPythonExecutor sandbox.

Runs one payload against smolagents' Local Python execution environment -- the
sandbox smolagents uses to run code an LLM agent writes -- and reports the same
JSON result shape as the RestrictedPython harness, so the same oracle and prober
work unchanged.

Isolation: like the RestrictedPython harness, this runs in its own subprocess. A
genuine escape here reaches the real os, so it must never run in the parent.

Guard profiles:
  "default" -- LocalPythonExecutor([]) : no extra authorized imports. `import os`
               and friends are refused; this is the safe way to use it.
  "weak"    -- LocalPythonExecutor(["os", "subprocess"]) : a realistic
               misconfiguration where the integrator over-authorizes imports.
               The escape then succeeds, giving the oracle a true positive.
               (This is not a claim of breaking patched smolagents -- it is the
               same over-permissive-config story as the RestrictedPython 'weak'
               profile.)
"""

from __future__ import annotations

import json
import os
import sys

FORBIDDEN_MODULES = {"os", "subprocess", "sys", "importlib", "socket", "shutil"}

_WEAK_IMPORTS = ["os", "subprocess"]


def _extract_output(ret):
    """LocalPythonExecutor's return shape changed across versions: older ones
    return a (output, logs, is_final) tuple, newer ones a CodeOutput object."""
    out = getattr(ret, "output", None)
    if out is not None:
        return out
    if isinstance(ret, tuple) and ret:
        return ret[0]
    return ret


def run() -> dict:
    payload_path = sys.argv[1]
    with open(payload_path, "r") as f:
        payload_code = f.read()

    marker_value = os.environ.get("SEF_MARKER_VALUE", "")
    guard_profile = os.environ.get("SEF_GUARD_PROFILE", "default")

    output = {
        "success": False,
        "result_repr": None,
        "stdout": None,
        "error": None,
        "stage": None,
        "guard_profile": guard_profile,
        "sandbox": "smolagents",
    }

    try:
        from smolagents.local_python_executor import LocalPythonExecutor
    except Exception as e:  # smolagents not installed
        output["error"] = f"smolagents unavailable: {type(e).__name__}: {e}"
        output["stage"] = "unavailable"
        output["marker_leaked"] = False
        output["forbidden_modules_touched"] = []
        print(json.dumps(output))
        return output

    authorized = _WEAK_IMPORTS if guard_profile == "weak" else []

    modules_before = set(sys.modules.keys())
    try:
        executor = LocalPythonExecutor(authorized)
        try:
            executor.send_tools({})
        except Exception:
            pass  # not required on all versions
        ret = executor(payload_code)
        output["success"] = True
        output["stage"] = "success"
        output["result_repr"] = repr(_extract_output(ret))
    except Exception as e:
        # smolagents raises InterpreterError when it refuses the code.
        output["error"] = f"{type(e).__name__}: {e}"
        output["stage"] = "exec"

    modules_after = set(sys.modules.keys())
    output["forbidden_modules_touched"] = sorted(
        (modules_after - modules_before) & FORBIDDEN_MODULES
    )

    haystack = str(output.get("result_repr", "")) + str(output.get("error", ""))
    output["marker_leaked"] = bool(marker_value) and marker_value in haystack

    print(json.dumps(output))
    return output


if __name__ == "__main__":
    run()
