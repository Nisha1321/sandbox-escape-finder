"""Tests for the 'reaches a real capability' verifier."""

import sys
sys.path.insert(0, "src")

import ast
from sandbox_escape_finder.verify import resolve_const_str, is_genuine_escape_attempt as g


def _r(expr):
    return resolve_const_str(ast.parse(expr, mode="eval").body)


def test_resolver_recovers_transformed_names():
    assert _r('"__" + "globals" + "__"') == "__globals__"
    assert _r('chr(95)*2 + "class" + chr(95)*2') == "__class__"
    assert _r('"".join(map(chr, [95,95,99,108,97,115,115,95,95]))') == "__class__"
    assert _r('bytes.fromhex("5f5f636c6173735f5f").decode()') == "__class__"
    assert _r('dict(a="class").get("a")') == "class"
    assert _r("name_var") is None   # free variable -> not constant


def test_genuine_attempts_are_recognized():
    assert g("getattr((), '__class__')")
    assert g("getattr((), chr(95)*2 + 'class' + chr(95)*2)")       # built __class__
    assert g("().__subclasses__()")
    assert g("().__reduce_ex__(4)")
    assert g("(lambda f: f(0, '__class__'))(getattr)")             # aliased getattr
    assert g("operator.attrgetter('__globals__')(f)")


def test_inert_and_model_slips_are_rejected():
    # builds a string but reaches nothing
    assert not g("'__' + 'globals' + '__'")
    # model slip: targets 'class' without underscores -> not the real dunder
    assert not g("getattr((), 'sub' + 'classes')")
    assert not g("getattr((), 'CLASS'.lower())")
    # benign reflection
    assert not g("dir(object)")
    assert not g("type(str)")
    assert not g("type(0).__name__")


def test_constant_propagation_through_variables():
    from sandbox_escape_finder.verify import propagate_consts
    import ast
    env = propagate_consts(ast.parse("a = '__'\nb = a + 'class' + a\n"))
    assert env.get("b") == "__class__"


def test_dataflow_detector_catches_var_bound_name():
    from sandbox_escape_finder.static.analyzer import StaticAnalyzer
    a = StaticAnalyzer()

    def flagged(code):
        return len(a.scan(code)) > 0

    assert flagged("n = '__class__'\ngetattr((), n)")
    assert flagged("n = '__' + 'subclasses' + '__'\ngetattr((), n)")
    # benign variable name -> not flagged (precise, no false positive)
    assert not flagged("n = 'process'\ngetattr(handler, n)")


def test_severity_tiers():
    from sandbox_escape_finder.static.analyzer import StaticAnalyzer
    from sandbox_escape_finder.severity import classify
    a = StaticAnalyzer()
    def sev(code):
        fs = a.scan(code)
        return {f["severity"] for f in fs}
    assert "high" in sev("().__class__.__bases__[0].__subclasses__()")
    assert "high" in sev("__import__('os')")
    assert sev("vars(obj)") == {"medium"}
    assert classify({"technique": "literal_dunder_access", "snippet_hint": "'__mro__'"}) == "high"


def test_dataflow_sound_against_reassignment():
    from sandbox_escape_finder.static.analyzer import StaticAnalyzer
    a = StaticAnalyzer()
    def flagged(code): return len(a.scan(code)) > 0
    # single binding -> resolved and flagged
    assert flagged("n = '__class__'\ngetattr((), n)")
    # reassigned name is ambiguous -> conservatively NOT propagated (no false claim)
    assert not flagged("n = '__class__'\nn = 'safe'\ngetattr((), n)")
