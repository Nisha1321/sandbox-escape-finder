"""Static-detection tests for obfuscated attribute access, plus benchmark guards."""

import sys
sys.path.insert(0, "src")

from sandbox_escape_finder.static.analyzer import StaticAnalyzer
from sandbox_escape_finder.static.detectors import fold_const_str
from sandbox_escape_finder.config import DEFAULT_CONFIG
from sandbox_escape_finder.corpus.static_benchmark import build_benchmark
import ast


def _flagged(analyzer, code):
    return len(analyzer.scan(code)) > 0


def test_const_folding_recovers_obfuscated_names():
    assert fold_const_str(ast.parse("'__sub' + 'classes__'", mode="eval").body) == "__subclasses__"
    assert fold_const_str(ast.parse("chr(95)+chr(95)+'x'", mode="eval").body) == "__x"
    # a runtime value cannot be folded
    assert fold_const_str(ast.parse("'pre_' + n", mode="eval").body) is None


def test_getattr_obfuscations_are_flagged_by_default():
    a = StaticAnalyzer()
    assert _flagged(a, "getattr((), '__subclasses__')")
    assert _flagged(a, "getattr((), '__sub' + 'classes__')")
    assert _flagged(a, "getattr((), chr(95)+chr(95)+'subclasses'+chr(95)+chr(95))")


def test_literal_attack_dunder_flagged_but_common_ones_not():
    a = StaticAnalyzer()
    assert _flagged(a, "x.__mro__")          # attack-only dunder
    assert not _flagged(a, "x.__class__")    # common, excluded from literal detector
    assert not _flagged(a, "obj.value")


def test_default_profile_no_false_positives_on_benchmark():
    a = StaticAnalyzer()
    benign = [s for s in build_benchmark() if not s["dangerous"]]
    fp = [s["code"] for s in benign if _flagged(a, s["code"])]
    assert fp == [], f"default detectors false-positived on: {fp}"


def test_default_recall_threshold():
    """Default detectors should catch every getattr/concat/chr obfuscation; the
    only dangerous samples they may miss are the dynamic ones (statically
    impossible) and the deliberately-excluded common literal dunders."""
    a = StaticAnalyzer()
    samples = [s for s in build_benchmark() if s["dangerous"]]
    for s in samples:
        if s["obfuscation"] in {"getattr", "concat", "chr"}:
            assert _flagged(a, s["code"]), f"missed recoverable obfuscation: {s['code']}"
    hit = sum(1 for s in samples if _flagged(a, s["code"]))
    assert hit / len(samples) >= 0.70


def test_dynamic_detector_raises_recall_when_enabled():
    cfg = dict(DEFAULT_CONFIG)
    cfg["enabled_techniques"] = list(DEFAULT_CONFIG["enabled_techniques"]) + [
        "dynamic_attribute_access"
    ]
    a = StaticAnalyzer(cfg)
    # the dynamic obfuscation that the default misses is now caught
    assert _flagged(a, "_n = '__subclasses__'\ngetattr((), _n)")
