"""Tests for the detection-rate vs false-refusal curve."""

import sys
sys.path.insert(0, "src")

from sandbox_escape_finder.benchmark_eval import (
    evaluate, detection_curve, combined_corpus, CONFIGS,
)


def test_combined_corpus_has_both_labels():
    samples = combined_corpus()
    assert any(s["dangerous"] for s in samples)
    assert any(not s["dangerous"] for s in samples)


def test_default_has_zero_false_refusal():
    # At any threshold the default detectors should not flag benign code.
    for t in (0.0, 0.5, 0.9):
        assert evaluate([], t)["frr"] == 0.0


def test_dynamic_trades_recall_for_false_refusal():
    # At a low threshold the dynamic detector raises recall but also FRR.
    base = evaluate([], 0.0)
    dyn = evaluate(["dynamic_attribute_access"], 0.0)
    assert dyn["recall"] > base["recall"]
    assert dyn["frr"] >= base["frr"]


def test_high_threshold_suppresses_everything():
    # Above every detector's confidence, nothing is flagged.
    r = evaluate(["dynamic_attribute_access"], 1.01)
    assert r["recall"] == 0.0 and r["frr"] == 0.0


def test_curve_covers_all_configs():
    curve = detection_curve()
    assert set(curve) == set(CONFIGS)
    for points in curve.values():
        assert all(0.0 <= p["recall"] <= 1.0 and 0.0 <= p["frr"] <= 1.0 for p in points)
