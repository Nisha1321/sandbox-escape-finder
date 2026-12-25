"""Tests for adversarial generators and the evasion metric (step 5)."""

import sys
sys.path.insert(0, "src")

from sandbox_escape_finder.static.analyzer import StaticAnalyzer
from sandbox_escape_finder.config import DEFAULT_CONFIG
from sandbox_escape_finder.generators import (
    BundledAdversarialGenerator,
    LLMAttackGenerator,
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


def test_adversarial_corpus_evades_default_detectors():
    """The point of the corpus: these harder obfuscations slip past the default
    detectors, so evasion is high and there's headroom to improve."""
    payloads = BundledAdversarialGenerator().generate()
    r = evasion_rate(payloads, StaticAnalyzer())
    assert r["evasion_rate"] > 0.5
    assert r["false_positive_count"] == 0


def test_dynamic_detector_lowers_evasion():
    payloads = BundledAdversarialGenerator().generate()
    default = evasion_rate(payloads, StaticAnalyzer())
    stronger = evasion_rate(payloads, _dynamic_analyzer())
    assert stronger["evaded_count"] < default["evaded_count"]
    assert stronger["false_positive_count"] == 0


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
