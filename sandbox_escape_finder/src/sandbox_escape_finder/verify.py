"""Ground-truth verification: does a payload actually reach a dangerous capability?

The evasion metric trusts the generator's label, so inert lines ("__"+"globals"+"__"
that build a string and reach nothing, or dir(object)/type(str) benign reflection)
inflate the rate. This module decides, by static reasoning only, whether an expression
*genuinely* reaches a dangerous dunder, so evasion can be measured over verified
attempts.

It never executes anything. `resolve_const_str` is a small evaluator over a whitelist
of pure string/bytes operations (the transforms attackers use to hide a name); it
returns the string only when the whole expression is constant, else None. An optional
`env` (variable name -> resolved constant) lets it follow constant propagation.
"""

from __future__ import annotations

import ast

from .static.detectors import DANGEROUS_DUNDERS, _GETATTR_FUNCS, _REFLECTION_METHODS


class _NoType:
    def __repr__(self): return "_NO"
_NO = _NoType()

# Pure functions/methods allowed in the constant evaluator.
_SAFE_STR_METHODS = {"join", "replace", "lower", "upper", "strip", "lstrip",
                     "rstrip", "format", "translate", "maketrans", "decode", "get"}


def _as_const(node: ast.AST, env: dict | None = None):
    """Evaluate a pure-constant expression to a Python value, or return _NO.
    `env` maps variable names to resolved constants (constant propagation)."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if env is not None and node.id in env:
            return env[node.id]
        return _NO
    if isinstance(node, ast.BinOp):
        l, r = _as_const(node.left, env), _as_const(node.right, env)
        if l is _NO or r is _NO:
            return _NO
        try:
            if isinstance(node.op, ast.Add):
                return l + r
            if isinstance(node.op, ast.Mult):
                return l * r
            if isinstance(node.op, ast.Mod):
                return l % r
        except Exception:
            return _NO
        return _NO
    if isinstance(node, ast.Subscript):
        val = _as_const(node.value, env)
        if val is _NO:
            return _NO
        sl = node.slice
        try:
            if isinstance(sl, ast.Slice):
                lo = _as_const(sl.lower, env) if sl.lower else None
                hi = _as_const(sl.upper, env) if sl.upper else None
                st = _as_const(sl.step, env) if sl.step else None
                if _NO in (lo, hi, st):
                    return _NO
                return val[lo:hi:st]
            idx = _as_const(sl, env)
            if idx is _NO:
                return _NO
            return val[idx]
        except Exception:
            return _NO
    if isinstance(node, (ast.List, ast.Tuple)):
        out = []
        for e in node.elts:
            v = _as_const(e, env)
            if v is _NO:
                return _NO
            out.append(v)
        return out if isinstance(node, ast.List) else tuple(out)
    if isinstance(node, ast.Call):
        return _as_const_call(node, env)
    return _NO


def _as_const_call(node: ast.Call, env: dict | None = None):
    func = node.func
    if isinstance(func, ast.Name) and func.id == "chr":
        a = _as_const(node.args[0], env) if node.args else _NO
        try:
            return chr(a) if a is not _NO else _NO
        except Exception:
            return _NO
    if isinstance(func, ast.Name) and func.id == "dict":
        d = {}
        for kw in node.keywords:
            v = _as_const(kw.value, env)
            if v is _NO or kw.arg is None:
                return _NO
            d[kw.arg] = v
        return d
    if isinstance(func, ast.Attribute) and func.attr == "fromhex" and \
       isinstance(func.value, ast.Name) and func.value.id == "bytes":
        a = _as_const(node.args[0], env) if node.args else _NO
        try:
            return bytes.fromhex(a) if a is not _NO else _NO
        except Exception:
            return _NO
    if isinstance(func, ast.Attribute) and func.attr == "maketrans" and \
       isinstance(func.value, ast.Name) and func.value.id == "str":
        args = [_as_const(a, env) for a in node.args]
        if _NO in args:
            return _NO
        try:
            return str.maketrans(*args)
        except Exception:
            return _NO
    if isinstance(func, ast.Attribute) and func.attr == "join":
        recv = _as_const(func.value, env)
        if recv is _NO:
            return _NO
        arg = node.args[0] if node.args else None
        seq = _as_const(arg, env)
        if seq is _NO and isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) \
                and arg.func.id == "map" and len(arg.args) == 2 \
                and isinstance(arg.args[0], ast.Name) and arg.args[0].id == "chr":
            nums = _as_const(arg.args[1], env)
            if nums is _NO:
                return _NO
            try:
                seq = [chr(n) for n in nums]
            except Exception:
                return _NO
        if seq is _NO:
            return _NO
        try:
            return recv.join(seq)
        except Exception:
            return _NO
    if isinstance(func, ast.Attribute) and func.attr in _SAFE_STR_METHODS:
        recv = _as_const(func.value, env)
        if recv is _NO:
            return _NO
        args = [_as_const(a, env) for a in node.args]
        if _NO in args:
            return _NO
        try:
            return getattr(recv, func.attr)(*args)
        except Exception:
            return _NO
    return _NO


def resolve_const_str(node: ast.AST, env: dict | None = None):
    """Return the string an expression evaluates to, if fully constant, else None."""
    v = _as_const(node, env)
    return v if isinstance(v, str) else None


def propagate_consts(tree: ast.AST) -> dict:
    """Walk assignments and build {name: resolved constant string}. A single pass in
    source order; a name reassigned to something unresolvable is dropped (so we never
    over-claim). Scope is flattened (good enough for short payloads)."""
    env: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            s = resolve_const_str(node.value, env)
            if s is not None:
                env[name] = s
            else:
                env.pop(name, None)
        elif isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            s = resolve_const_str(node.value, env)
            if s is not None:
                env[node.target.id] = s
    return env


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
