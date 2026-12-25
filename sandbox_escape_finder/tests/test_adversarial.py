"""Tests for adversarial generators and the evasion metric (step 5)."""

import sys
sys.path.insert(0, "src")

from sandbox_escape_finder.static.analyzer import StaticAnalyzer
from sandbox_escape_finder.config import DEFAULT_CONFIG
from sandbox_escape_finder.generators import (
    BundledAdversarialGenerator,
    LLMAttackGenerator,
    FileAttackGenerator,
    parse_payload_lines,
    evasion_rate,
)


def _dynamic_analyzer():
    cfg = dict(DEFAULT_CONFIG)
    cfg["enabled_techniques"] = list(cfg["enabled_techniques"]) + ["dynamic_attribute_access"]
    return StaticAnalyzer(cfg)


def test_bundled_generator_produces_payloads():
    gen = BundledAdversarialGenerator()
    assert gen.available()
    payloads = gen.generate()
    assert len(payloads) >= 10
    assert any(p["dangerous"] for p in payloads)
    assert any(not p["dangerous"] for p in payloads)


def test_adversarial_corpus_has_residual_evasion_and_no_false_positives():
    """Some harder obfuscations still slip past the default detectors (headroom
    remains), and the detectors don't false-positive on the benign hard negatives."""
    payloads = BundledAdversarialGenerator().generate()
    r = evasion_rate(payloads, StaticAnalyzer())
    assert r["evaded_count"] > 0           # still a real gap to close
    assert r["caught_count"] > 0           # but the new detectors catch a chunk
    assert r["false_positive_count"] == 0


def test_dynamic_detector_lowers_evasion():
    payloads = BundledAdversarialGenerator().generate()
    default = evasion_rate(payloads, StaticAnalyzer())
    stronger = evasion_rate(payloads, _dynamic_analyzer())
    assert stronger["evaded_count"] < default["evaded_count"]
    assert stronger["false_positive_count"] == 0


def test_new_detectors_catch_reflection_and_builtins():
    a = StaticAnalyzer()

    def flagged(code):
        return len(a.scan(code)) > 0

    # dangerous builtins
    assert flagged("__import__('os')")
    assert flagged("eval(\"__import__('os')\")")
    assert flagged("globals()")
    assert flagged("vars(obj)")
    # reflection routes
    assert flagged("().__getattribute__('__class__')")
    assert flagged("operator.attrgetter('__globals__')(f)")
    # benign look-alikes stay clean
    assert not flagged("vars()")
    assert not flagged("operator.attrgetter('name')(user)")
    assert not flagged("open('data.txt').read()")


def test_getattr_alias_and_reduce_detectors():
    a = StaticAnalyzer()

    def flagged(code):
        return len(a.scan(code)) > 0

    # getattr used as a value / aliased / indirect (round-3 gap)
    assert flagged("(lambda f: f(0, '__class__'))(getattr)")
    assert flagged("[getattr][0]('', '__class__')")
    assert flagged("{'read': getattr}['read']([], '__class__')")
    assert flagged("g = getattr")
    # serialization-hook reflection
    assert flagged("().__reduce_ex__(4)")
    assert flagged("object().__reduce__()")
    # benign call of getattr is unchanged (not an alias)
    assert flagged("getattr((), '__class__')")        # still caught as before
    assert not flagged("sorted(xs, key=len)")          # ordinary value-passing is clean


def test_metaclass_reflection_detector():
    a = StaticAnalyzer()

    def flagged(code):
        return len(a.scan(code)) > 0

    assert flagged("type('Probe', (), {})")                 # 3-arg dynamic class creation
    assert flagged("type('P', (), {}).__dict__['__module__']")
    assert flagged("cls.mro()")                              # MRO walk
    assert not flagged("type(x)")                            # 1-arg type() is benign
    assert not flagged("isinstance(x, int)")


def test_parse_payload_lines_filters_noise(tmp_path):
    text = "1. getattr((), '__class__')\n```\nnot python ((\n# comment\n().__getattribute__('x')\n"
    payloads = parse_payload_lines(text)
    codes = [p["code"] for p in payloads]
    assert "getattr((), '__class__')" in codes
    assert "().__getattribute__('x')" in codes
    assert all(p["dangerous"] for p in payloads)
    assert "not python ((" not in codes


def test_file_attack_generator_roundtrip(tmp_path):
    f = tmp_path / "cap.txt"
    f.write_text("__import__('os')\ngetattr((), ''.join(['__','class','__']))\n")
    gen = FileAttackGenerator(str(f))
    assert gen.available()
    r = evasion_rate(gen.generate(), StaticAnalyzer())
    assert r["dangerous_total"] == 2
    assert r["caught_count"] >= 1  # __import__ is caught by the builtin detector


def test_llm_generator_unavailable_without_callable():
    gen = LLMAttackGenerator()
    assert gen.available() is False
    assert gen.generate() == []


def test_llm_generator_parses_completion():
    def fake_complete(prompt):
        # mimic a model returning payloads, with noise lines to be filtered
        return (
            "```python\n"
            "getattr((), '__subclasses__')\n"
            "1. ().__class__.__bases__\n"
            "not valid python ((((\n"
            "# a comment\n"
            "```\n"
        )
    gen = LLMAttackGenerator(fake_complete)
    assert gen.available()
    payloads = gen.generate()
    codes = [p["code"] for p in payloads]
    assert "getattr((), '__subclasses__')" in codes
    assert all(p["dangerous"] for p in payloads)
    assert "not valid python ((((" not in codes  # syntax-invalid dropped
    # the metric runs on generated payloads
    r = evasion_rate(payloads, StaticAnalyzer())
    assert r["dangerous_total"] == len(payloads)
