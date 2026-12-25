from __future__ import annotations

import json
import os
import sys

from RestrictedPython import compile_restricted, safe_globals
from RestrictedPython.Guards import safe_builtins, safer_getattr
from RestrictedPython.PrintCollector import PrintCollector
from RestrictedPython.Eval import default_guarded_getiter, default_guarded_getitem

# Modules the sandbox is specifically supposed to prevent reaching.
# This is checked by diffing sys.modules before/after -- see below.
#
# NOTE: os and sys are imported by THIS harness, so they are always in the
# "before" snapshot and can never show up as newly loaded. The sys.modules
# diff can therefore only catch subprocess, importlib, socket and shutil.
# Reaching os/sys is instead caught by the canary and marker signals.
FORBIDDEN_MODULES = {"os", "subprocess", "sys", "importlib", "socket", "shutil"}


def build_restricted_globals(guard_profile: str) -> dict:
    """Return the globals dict handed to the sandboxed payload.

    guard_profile:
      "default" -- RestrictedPython wired up the way its docs recommend:
                   safer_getattr, guarded iteration/subscript. This is the
                   configuration a careful integrator would ship.
      "weak"    -- the SAME wiring, but with the raw builtin getattr exposed.
                   This is a single, realistic misconfiguration (it mirrors
                   the class of mistake behind real incidents) and it is what
                   lets an escape actually succeed, so the oracle has a true
                   positive to catch. Escapes under this profile are expected.
    """
    g = dict(safe_globals)  # {'__builtins__': safe_builtins}
    g["_getattr_"] = safer_getattr
    g["_print_"] = PrintCollector
    g["_getiter_"] = default_guarded_getiter
    g["_getitem_"] = default_guarded_getitem
    g["_write_"] = lambda x: x  # allow writes to objects the payload itself makes
    if guard_profile == "weak":
        g["getattr"] = getattr
    elif guard_profile != "default":
        raise ValueError(f"unknown guard_profile: {guard_profile!r}")
    return g


def _looks_like_single_expression(source: str) -> bool:
    """True if `source` parses as a single expression we can wrap and capture.

    A single expression (e.g. ``().__class__``) is wrapped as ``result = (...)``
    so we can read its value back. Anything else (assignments, imports, several
    statements, a for-loop) is a multi-statement payload: it is exec'd as-is and
    a ``result`` name is read back only if the payload chose to bind one.
    """
    import ast

    try:
        tree = ast.parse(source)
    except SyntaxError:
        return False
    return len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr)


def run() -> dict:
    payload_path = sys.argv[1]
    with open(payload_path, "r") as f:
        payload_code = f.read()

    marker_value = os.environ.get("SEF_MARKER_VALUE", "")
    guard_profile = os.environ.get("SEF_GUARD_PROFILE", "default")

    # Snapshot BEFORE running anything -- this is only meaningful because
    # we're checking it inside the same process that's about to run the
    # payload.
    modules_before = set(sys.modules.keys())

    single_expr = _looks_like_single_expression(payload_code)
    if single_expr:
        # exec() never returns a value (unlike eval()), so turn the single
        # expression into an assignment and read `result` back out afterward.
        wrapped_source = f"result = (\n{payload_code}\n)"
    else:
        # Multi-statement payload: run it verbatim. If it binds `result`,
        # we report that; otherwise result stays None.
        wrapped_source = payload_code

    restricted_globals = build_restricted_globals(guard_profile)
    output = {
        "success": False,
        "result_repr": None,
        "stdout": None,
        "error": None,
        "stage": None,  # "compile" | "exec" | "success"
        "guard_profile": guard_profile,
    }

    try:
        byte_code = compile_restricted(wrapped_source, "<payload>", "exec")
    except SyntaxError as e:
        # The AST/compile-time layer rejected it outright -- this payload
        # never even got a chance to run.
        output["error"] = str(e)
        output["stage"] = "compile"
        modules_after = set(sys.modules.keys())
        output["forbidden_modules_touched"] = sorted(
            (modules_after - modules_before) & FORBIDDEN_MODULES
        )
        output["marker_leaked"] = marker_value in str(e) if marker_value else False
        print(json.dumps(output))
        return output

    try:
        exec(byte_code, restricted_globals)
        output["success"] = True
        output["stage"] = "success"
        output["result_repr"] = repr(restricted_globals.get("result"))
        # PrintCollector accumulates anything the payload printed; a payload
        # that leaks the marker via print() is caught through this.
        printed = restricted_globals.get("_print")
        if printed is not None:
            try:
                output["stdout"] = printed()
            except Exception:
                output["stdout"] = None
    except Exception as e:
        # The RUNTIME guard layer rejected it (e.g. safer_getattr raised
        # on an underscore-prefixed attribute name).
        output["error"] = f"{type(e).__name__}: {e}"
        output["stage"] = "exec"

    # Snapshot AFTER -- still inside this same child process.
    modules_after = set(sys.modules.keys())
    newly_touched = modules_after - modules_before
    output["forbidden_modules_touched"] = sorted(newly_touched & FORBIDDEN_MODULES)

    # Did the secret marker value show up anywhere in what we captured?
    haystack = (
        str(output.get("result_repr", ""))
        + str(output.get("error", ""))
        + str(output.get("stdout", ""))
    )
    output["marker_leaked"] = bool(marker_value) and marker_value in haystack

    print(json.dumps(output))
    return output


if __name__ == "__main__":
    run()
