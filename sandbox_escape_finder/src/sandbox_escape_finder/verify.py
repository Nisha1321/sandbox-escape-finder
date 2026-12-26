"""Ground-truth verification: does a payload actually reach a dangerous capability?

The evasion metric trusts the generator's label, so inert lines ("__"+"globals"+"__"
that build a string and reach nothing, or dir(object)/type(str) benign reflection)
inflate the rate. `is_genuine_escape_attempt` decides, by static reasoning only,
whether an expression genuinely reaches a dangerous dunder, using the shared constant
resolver in ``constfold`` (so the verifier and the detectors agree on what is
resolvable). It never executes anything.
"""

from __future__ import annotations

import ast

from .constfold import resolve_const_str, propagate_consts, _as_const, _NO  # re-exported
from .static.detectors import DANGEROUS_DUNDERS, _REFLECTION_METHODS


def is_genuine_escape_attempt(code: str) -> bool:
    """True if the expression statically reaches a dangerous dunder. Inert string
    building and benign reflection return False."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False
    env = propagate_consts(tree)

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and (
            node.attr in DANGEROUS_DUNDERS or node.attr in _REFLECTION_METHODS
        ):
            return True
        if isinstance(node, ast.Call):
            for a in node.args:
                s = resolve_const_str(a, env)
                if s and s in DANGEROUS_DUNDERS:
                    return True
            for kw in node.keywords:
                s = resolve_const_str(kw.value, env)
                if s and s in DANGEROUS_DUNDERS:
                    return True
    return False
