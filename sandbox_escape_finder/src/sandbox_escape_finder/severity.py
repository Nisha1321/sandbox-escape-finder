"""Severity tiers for findings.

Not every reached dunder is equally dangerous. A finding is scored:

- high   -- reaches a gadget that leads to code execution or the full class/module
            graph: __subclasses__/__bases__/__mro__, __globals__/__closure__,
            __builtins__, __reduce__(_ex__), frame internals, eval/exec/__import__,
            getattr aliasing, dynamic class creation.
- medium -- reaches type/attribute info or a namespace dump: __class__, __dict__,
            __getattribute__, globals()/locals()/vars(), a generic attrgetter.
- low    -- anything else that still tripped a detector.

The tier is derived from the finding's technique and, where the attribute name is
known (it is embedded in the hint), from that name.
"""

from __future__ import annotations

_HIGH_DUNDERS = {
    "__subclasses__", "__bases__", "__base__", "__mro__", "__globals__",
    "__closure__", "__builtins__", "__subclasshook__", "__reduce__", "__reduce_ex__",
    "gi_frame", "f_back", "f_globals", "f_locals", "cr_frame",
}
_MEDIUM_DUNDERS = {"__class__", "__dict__", "__init__", "__getattribute__",
                   "__getattr__", "__setattr__", "__delattr__"}

# Techniques whose severity doesn't depend on a specific name.
_TECH_HIGH = {
    "subclasses_traversal", "globals_closure_access", "builtins_restoration",
    "frame_introspection", "getattr_alias", "metaclass_reflection",
}
_TECH_MEDIUM = {"dynamic_attribute_access", "format_string_attribute_access"}

_HIGH_BUILTINS = {"eval", "exec", "compile", "__import__"}
_MEDIUM_BUILTINS = {"globals", "locals", "vars"}


def classify(finding: dict) -> str:
    tech = finding.get("technique", "")
    hint = finding.get("snippet_hint", "")

    if tech == "dangerous_builtin":
        if any(b in hint for b in _HIGH_BUILTINS):
            return "high"
        return "medium"

    if tech in _TECH_HIGH:
        return "high"
    if tech in _TECH_MEDIUM:
        return "medium"

    # name-bearing techniques: decide by the dunder mentioned in the hint
    if any(d in hint for d in _HIGH_DUNDERS):
        return "high"
    if any(d in hint for d in _MEDIUM_DUNDERS):
        return "medium"
    return "low"
