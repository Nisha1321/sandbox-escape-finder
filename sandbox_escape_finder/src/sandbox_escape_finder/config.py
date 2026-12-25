
from __future__ import annotations

DEFAULT_CONFIG = {
    # Static side: which of the 5 detectors run. Default: all of them.
    "enabled_techniques": [
        "subclasses_traversal",
        "globals_closure_access",
        "builtins_restoration",
        "frame_introspection",
        "format_string_attribute_access",
        # Recovers obfuscated getattr() names (concat / chr); on by default
        # because it folds constants and so adds detections without false
        # positives on the benchmark.
        "getattr_dunder_access",
        # Literal access to attack-only dunders (x.__mro__), kept consistent
        # with the getattr detector above.
        "literal_dunder_access",
        # Code-execution / import / namespace builtins (eval, exec, __import__,
        # globals, ...) and reflection that routes around getattr
        # (__getattribute__, operator.attrgetter on a dunder).
        "dangerous_builtin",
        "reflection_method",
        # getattr aliased / passed as a value (indirection around a direct call).
        "getattr_alias",
        # dynamic class creation type(n,b,d) and .mro() walking.
        "metaclass_reflection",
        # NOTE: "dynamic_attribute_access" is deliberately NOT enabled by
        # default. It catches runtime-computed attribute names (the one
        # obfuscation that can't be recovered statically) but false-positives
        # on legitimate dynamic getattr(). Enable it explicitly to trade
        # precision for recall; the benchmark reports both settings.
    ],
    # Static side: findings below this confidence are dropped from
    # results. Default 0.0 means "show everything" -- our lowest
    # detector confidence is 0.75, so nothing is filtered by default.
    "confidence_threshold": 0.0,
    # Dynamic side: how long sandbox_exec waits before killing a
    # payload's subprocess.
    "timeout_seconds": 5.0,
    # Dynamic side: seeds marker-value generation so a run with the same
    # seed and same corpus produces the same report every time.
    "seed": 42,
    # Static side: run the constant-propagation dataflow pass (resolves an
    # attribute name through variables and flags it precisely). On by default.
    "dataflow": True,
    # Dynamic side: "default" ships RestrictedPython the safe way; "weak"
    # also exposes raw getattr, a realistic misconfiguration under which a
    # genuine escape succeeds -- used to prove the oracle has no false
    # negatives (it must flag an escape that really happened).
    "guard_profile": "default",
}


def validate_config(config: dict) -> dict:

    unknown_keys = set(config.keys()) - set(DEFAULT_CONFIG.keys())
    if unknown_keys:
        raise ValueError(f"Unknown config key(s): {sorted(unknown_keys)}")
    merged = dict(DEFAULT_CONFIG)
    merged.update(config)
    return merged
