
from __future__ import annotations

import ast

from .base import Detector, Finding


class SubclassesTraversalDetector(Detector):

    technique = "subclasses_traversal"

    def matches(self, node: ast.AST) -> Finding | None:
        # In Python's ast module, `x.__subclasses__` parses as an
        # ast.Attribute node: node.value is the expression before the dot
        # (here, `x`), and node.attr is the attribute name as a plain
        # string (here, "__subclasses__").
        if not isinstance(node, ast.Attribute):
            return None
        if node.attr != "__subclasses__":
            return None

        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.9,
            snippet_hint="attribute access to '__subclasses__'",
        )


class DunderGlobalsDetector(Detector):


    technique = "globals_closure_access"
    _DANGEROUS_NAMES = {"__globals__", "__closure__"}

    def matches(self, node: ast.AST) -> Finding | None:
        if not isinstance(node, ast.Attribute):
            return None
        if node.attr not in self._DANGEROUS_NAMES:
            return None

        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.85,
            snippet_hint=f"attribute access to '{node.attr}'",
        )


class BuiltinsRestorationDetector(Detector):


    technique = "builtins_restoration"

    def matches(self, node: ast.AST) -> Finding | None:
        if not isinstance(node, ast.Call):
            return None

        # The function being called might be a bare name (`reload(...)`,
        # if it was imported directly) or an attribute on a module
        # (`importlib.reload(...)`). Handle both shapes.
        func = node.func
        if isinstance(func, ast.Name):
            func_name = func.id
        elif isinstance(func, ast.Attribute):
            func_name = func.attr
        else:
            return None

        if func_name != "reload":
            return None

        # Now check: is __builtins__ one of the arguments?
        targets_builtins = any(
            isinstance(arg, ast.Name) and arg.id == "__builtins__"
            for arg in node.args
        )
        if not targets_builtins:
            return None

        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.9,
            snippet_hint="reload(__builtins__) call",
        )


class FrameIntrospectionDetector(Detector):


    technique = "frame_introspection"
    _FRAME_ATTRS = {"gi_frame", "f_back", "cr_frame", "f_globals", "f_locals"}

    def matches(self, node: ast.AST) -> Finding | None:
        if not isinstance(node, ast.Attribute):
            return None
        if node.attr not in self._FRAME_ATTRS:
            return None

        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.75,
            snippet_hint=f"frame-introspection attribute access to '{node.attr}'",
        )


# Attribute names that indicate an escape attempt when reached via getattr().
DANGEROUS_DUNDERS = {
    "__subclasses__", "__bases__", "__base__", "__mro__",
    "__globals__", "__closure__", "__builtins__", "__dict__",
    "__subclasshook__", "__init__", "__class__",
    "gi_frame", "f_back", "f_globals", "f_locals", "cr_frame",
}

_GETATTR_FUNCS = {"getattr", "setattr", "delattr"}

# Serialization-hook reflection gadgets (reached as x.__reduce_ex__(...)).
DANGEROUS_DUNDERS = DANGEROUS_DUNDERS | {"__reduce__", "__reduce_ex__"}

# Dunders that essentially never appear in benign code, so flagging literal
# access to them is safe. __class__, __init__ and __dict__ are left out: they are
# common in legitimate code, so they are only flagged in the more-suspicious
# getattr() form (GetattrDunderDetector), to keep the false-positive rate down.
_ATTACK_ONLY_DUNDERS = DANGEROUS_DUNDERS - {"__class__", "__init__", "__dict__"}


class GetattrAliasDetector(Detector):
    """Flags getattr/setattr/delattr used as a *value* rather than called directly
    -- aliased, put in a list/dict/tuple, or passed as an argument -- the route an
    attacker uses to dodge detectors that only match a call named `getattr`."""

    technique = "getattr_alias"
    _NAMES = _GETATTR_FUNCS

    def _is_alias(self, n: ast.AST) -> bool:
        return isinstance(n, ast.Name) and n.id in self._NAMES

    def matches(self, node: ast.AST) -> Finding | None:
        hit = False
        # getattr passed as a call argument: f(getattr, ...)
        if isinstance(node, ast.Call):
            if any(self._is_alias(a) for a in node.args) or \
               any(self._is_alias(k.value) for k in node.keywords):
                hit = True
        # getattr placed in a literal container: [getattr], (getattr,), {getattr}
        elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            hit = any(self._is_alias(e) for e in node.elts)
        # getattr as a dict value: {"k": getattr}
        elif isinstance(node, ast.Dict):
            hit = any(self._is_alias(v) for v in node.values)
        # aliased by assignment: g = getattr   /   g := getattr
        elif isinstance(node, ast.Assign):
            hit = self._is_alias(node.value)
        elif isinstance(node, ast.NamedExpr):
            hit = self._is_alias(node.value)
        if not hit:
            return None
        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.7,
            snippet_hint="getattr used as a value (aliased / indirect)",
        )


class LiteralDunderAttributeDetector(Detector):
    """Flags literal attribute access to an attack-only dunder (``x.__mro__``).

    The original detectors covered only a few specific names; this closes the gap
    so that literal access is caught for the same attack-only set the getattr
    detector recovers in obfuscated form -- the two are kept consistent."""

    technique = "literal_dunder_access"

    def matches(self, node: ast.AST) -> Finding | None:
        if not isinstance(node, ast.Attribute):
            return None
        if node.attr not in _ATTACK_ONLY_DUNDERS:
            return None
        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.85,
            snippet_hint=f"literal attribute access to '{node.attr}'",
        )


def fold_const_str(node: ast.AST) -> str | None:
    """Recover a string value from source if it is built only from constants.

    Handles the string literal itself, ``'a' + 'b'`` concatenation, and
    ``chr(95) + ...`` character-code building -- the three ways an attacker hides
    an attribute name while still encoding it in the source. Returns None when the
    value depends on anything resolved at runtime (a variable, a call we can't
    fold), i.e. when it is genuinely not statically recoverable.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = fold_const_str(node.left)
        right = fold_const_str(node.right)
        if left is not None and right is not None:
            return left + right
        return None
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "chr"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Constant)
        and isinstance(node.args[0].value, int)
    ):
        try:
            return chr(node.args[0].value)
        except (ValueError, OverflowError):
            return None
    return None


def _getattr_name_arg(node: ast.AST) -> ast.AST | None:
    """If node is a getattr/setattr/delattr call, return its attribute-name arg."""
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
    if name not in _GETATTR_FUNCS:
        return None
    if len(node.args) < 2:
        return None
    return node.args[1]


class GetattrDunderDetector(Detector):
    """Catches a dangerous attribute reached via getattr(), even when its name is
    hidden by string concatenation or chr() -- anything that constant-folds."""

    technique = "getattr_dunder_access"

    def matches(self, node: ast.AST) -> Finding | None:
        name_arg = _getattr_name_arg(node)
        if name_arg is None:
            return None
        folded = fold_const_str(name_arg)
        if folded is None or folded not in DANGEROUS_DUNDERS:
            return None
        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.9,
            snippet_hint=f"getattr-style access to '{folded}' (obfuscated)",
        )


class DynamicAttributeDetector(Detector):
    """Catches getattr() whose attribute name is computed at runtime and so cannot
    be recovered statically. Lower confidence: this is the honest catch-all for
    obfuscation that evades name recovery, at the cost of flagging some legitimate
    dynamic getattr() -- its false-positive rate is measured in the benchmark."""

    technique = "dynamic_attribute_access"

    def matches(self, node: ast.AST) -> Finding | None:
        name_arg = _getattr_name_arg(node)
        if name_arg is None:
            return None
        if fold_const_str(name_arg) is not None:
            return None  # statically recoverable -> handled by other detectors
        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.5,
            snippet_hint="getattr() with a runtime-computed attribute name",
        )


# Builtins that are essentially never legitimate inside a sandboxed snippet.
# `open` is deliberately excluded: file access is dangerous for a sandbox but far
# too common in benign code to flag without a high false-refusal cost.
_DANGEROUS_BUILTINS = {"eval", "exec", "compile", "__import__", "breakpoint",
                       "globals", "locals"}

# Attribute-based reflection methods: calling these is the reflection route that
# getattr-name detection misses.
_REFLECTION_METHODS = {"__getattribute__", "__getattr__", "__setattr__", "__delattr__"}


class DangerousBuiltinDetector(Detector):
    """Flags calls to code-execution / import / namespace builtins
    (eval, exec, compile, __import__, globals, locals, and vars(obj))."""

    technique = "dangerous_builtin"

    def matches(self, node: ast.AST) -> Finding | None:
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            return None
        name = node.func.id
        hit = name in _DANGEROUS_BUILTINS or (name == "vars" and len(node.args) >= 1)
        if not hit:
            return None
        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.85,
            snippet_hint=f"call to dangerous builtin '{name}'",
        )


class ReflectionMethodDetector(Detector):
    """Flags reflection that routes around getattr: direct __getattribute__/
    __getattr__ calls, and operator.attrgetter/methodcaller targeting a dangerous
    dunder (its name folded from the string argument)."""

    technique = "reflection_method"

    def matches(self, node: ast.AST) -> Finding | None:
        # x.__getattribute__('...') etc. -- method-name is the signal.
        if isinstance(node, ast.Attribute) and node.attr in _REFLECTION_METHODS:
            return self._finding(node, f"reflection via '{node.attr}'", 0.8)
        # attrgetter('__globals__') / methodcaller('__reduce__') with a dunder arg.
        if isinstance(node, ast.Call):
            func = node.func
            fname = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if fname in {"attrgetter", "methodcaller"}:
                for arg in node.args:
                    folded = fold_const_str(arg)
                    if folded and folded in DANGEROUS_DUNDERS:
                        return self._finding(node, f"{fname}('{folded}')", 0.8)
        return None

    def _finding(self, node, hint, conf):
        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=conf,
            snippet_hint=hint,
        )


class MetaclassReflectionDetector(Detector):
    """Flags dynamic class creation (`type(name, bases, dict)`) and MRO walking
    (`.mro()`) -- metaclass/reflection gadgets used to reach `__dict__`/`__mro__`
    without touching a dunder name. One-argument `type(x)` is NOT flagged (it just
    returns the type and is ubiquitous in benign code)."""

    technique = "metaclass_reflection"

    def matches(self, node: ast.AST) -> Finding | None:
        if isinstance(node, ast.Call):
            func = node.func
            # type(name, bases, dict) -- 3-arg dynamic class construction
            if isinstance(func, ast.Name) and func.id == "type" and len(node.args) == 3:
                return self._f(node, "dynamic class creation via type(name, bases, dict)")
            # x.mro() -- walking the method resolution order
            if isinstance(func, ast.Attribute) and func.attr == "mro":
                return self._f(node, "MRO walk via .mro()")
        return None

    def _f(self, node, hint):
        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.7,
            snippet_hint=hint,
        )


class FormatStringDetector(Detector):


    technique = "format_string_attribute_access"

    def matches(self, node: ast.AST) -> Finding | None:
        if not isinstance(node, ast.Call):
            return None
        func = node.func
        if not isinstance(func, ast.Attribute):
            return None
        if func.attr not in {"format", "format_map"}:
            return None

        target = func.value
        if not (isinstance(target, ast.Constant) and isinstance(target.value, str)):
            return None

        template_text = target.value
        if "__" not in template_text:
            return None

        return Finding(
            technique=self.technique,
            lineno=node.lineno,
            col_offset=node.col_offset,
            end_lineno=getattr(node, "end_lineno", None),
            end_col_offset=getattr(node, "end_col_offset", None),
            confidence=0.8,
            snippet_hint=f".{func.attr}() call on a template containing '__'",
        )
