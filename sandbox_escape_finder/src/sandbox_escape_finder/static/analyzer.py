
from __future__ import annotations

import ast

from .base import Detector
from .detectors import (
    SubclassesTraversalDetector,
    DunderGlobalsDetector,
    BuiltinsRestorationDetector,
    FrameIntrospectionDetector,
    FormatStringDetector,
    GetattrDunderDetector,
    DynamicAttributeDetector,
    LiteralDunderAttributeDetector,
    DangerousBuiltinDetector,
    ReflectionMethodDetector,
    GetattrAliasDetector,
    MetaclassReflectionDetector,
)
from ..config import validate_config

_ALL_DETECTORS = {
    "subclasses_traversal": SubclassesTraversalDetector,
    "globals_closure_access": DunderGlobalsDetector,
    "builtins_restoration": BuiltinsRestorationDetector,
    "frame_introspection": FrameIntrospectionDetector,
    "format_string_attribute_access": FormatStringDetector,
    "getattr_dunder_access": GetattrDunderDetector,
    "dynamic_attribute_access": DynamicAttributeDetector,
    "literal_dunder_access": LiteralDunderAttributeDetector,
    "dangerous_builtin": DangerousBuiltinDetector,
    "reflection_method": ReflectionMethodDetector,
    "getattr_alias": GetattrAliasDetector,
    "metaclass_reflection": MetaclassReflectionDetector,
}


class StaticAnalyzer:
    def __init__(self, config: dict | None = None):
        self.config = validate_config(config or {})
        enabled = self.config["enabled_techniques"]
        self.detectors: list[Detector] = [
            _ALL_DETECTORS[name]() for name in enabled if name in _ALL_DETECTORS
        ]

    def scan(self, source_code: str) -> list[dict]:
        tree = ast.parse(source_code)
        findings = []
        threshold = self.config["confidence_threshold"]
        for node in ast.walk(tree):
            for detector in self.detectors:
                finding = detector.matches(node)
                if finding is not None and finding.confidence >= threshold:
                    findings.append(finding.to_dict())
        if self.config.get("dataflow", True):
            findings.extend(self._dataflow_findings(tree, threshold))
        from ..severity import classify
        for f in findings:
            f["severity"] = classify(f)
        return findings

    def _dataflow_findings(self, tree: ast.AST, threshold: float) -> list[dict]:
        """Constant-propagation pass: resolve an attribute name through variables
        (`n = '__class__'; getattr(x, n)`) and flag precisely. This catches the
        bound-to-a-variable case that only the false-positive-prone dynamic detector
        would otherwise reach -- here at high confidence and zero false positives,
        because it fires only when the name resolves to a known dangerous dunder."""
        from ..verify import propagate_consts, resolve_const_str, DANGEROUS_DUNDERS
        from .detectors import _GETATTR_FUNCS
        conf = 0.9
        if conf < threshold:
            return []
        env = propagate_consts(tree)
        if not env:
            return []
        out = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            fname = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if fname not in _GETATTR_FUNCS and fname not in {"attrgetter", "methodcaller"}:
                continue
            for a in node.args:
                # only via env (a bare constant is already handled by other detectors)
                if isinstance(a, ast.Name) or not isinstance(a, ast.Constant):
                    s = resolve_const_str(a, env)
                    if s and s in DANGEROUS_DUNDERS:
                        out.append({
                            "technique": "dataflow_name",
                            "lineno": node.lineno,
                            "col_offset": node.col_offset,
                            "end_lineno": getattr(node, "end_lineno", None),
                            "end_col_offset": getattr(node, "end_col_offset", None),
                            "confidence": conf,
                            "snippet_hint": f"attribute name '{s}' resolved via a variable",
                        })
                        break
        return out
