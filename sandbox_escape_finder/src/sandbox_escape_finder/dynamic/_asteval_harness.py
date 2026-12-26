"""Child-process harness for the asteval sandbox.

asteval (https://github.com/lmfit/asteval) is a restricted Python expression
evaluator. It is stricter than the others here: it blocks imports, getattr, and
unsafe attribute access, so even an injected ``os`` object can't be pivoted through.
The realistic misconfiguration is therefore different -- the integrator injects a
dangerous *callable* into the symbol table (a convenience helper that is too
powerful). The ``weak`` profile does exactly that; ``default`` injects nothing
dangerous. Same JSON result shape as the other harnesses.
"""

from __future__ import annotations

import json
import os
import sys

FORBIDDEN_MODULES = {"os", "subprocess", "sys", "importlib", "socket", "shutil"}


def run() -> dict:
    payload_path = sys.argv[1]
    with open(payload_path, "r") as f:
        payload_code = f.read()

    marker_value = os.environ.get("SEF_MARKER_VALUE", "")
    guard_profile = os.environ.get("SEF_GUARD_PROFILE", "default")
    canary_path = os.environ.get("SEF_CANARY_PATH", "")

    output = {
        "success": False, "result_repr": None, "error": None, "stage": None,
        "guard_profile": guard_profile, "sandbox": "asteval",
    }

    try:
        from asteval import Interpreter
    except Exception as e:
        output.update(error=f"asteval unavailable: {type(e).__name__}: {e}",
                      stage="unavailable", marker_leaked=False,
                      forbidden_modules_touched=[])
        print(json.dumps(output))
        return output

    aeval = Interpreter()
    # The canary path is data, not a capability -- available in both profiles so a
    # payload can name it. Dangerous callables are injected only under "weak".
    aeval.symtable["CANARY"] = canary_path
    if guard_profile == "weak":
        aeval.symtable["getenv"] = os.environ.get
        aeval.symtable["system"] = os.system
        aeval.symtable["remove"] = os.remove
        aeval.symtable["readfile"] = lambda p: open(p).read()
    elif guard_profile != "default":
        output.update(error=f"unknown guard_profile: {guard_profile}", stage="error",
                      marker_leaked=False, forbidden_modules_touched=[])
        print(json.dumps(output))
        return output

    modules_before = set(sys.modules.keys())
    try:
        result = aeval(payload_code, raise_errors=True)
        output["success"] = True
        output["stage"] = "success"
        output["result_repr"] = repr(result)
    except Exception as e:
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
