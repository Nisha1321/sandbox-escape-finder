"""Detection-rate vs false-refusal-rate evaluation for the static detectors.

This is the research core: how well the static guardrail flags escape attempts
(recall / detection rate) against how often it wrongly flags benign code (false
refusal rate, FRR -- the safety-utility tradeoff from CyberSecEval 2). Sweeping the
confidence threshold traces the curve; comparing detector sets gives the operating
points. The labeled data is the obfuscation benchmark plus the harder adversarial
corpus, so the curve reflects both common and evasive attacks.
"""

from __future__ import annotations

from .static.analyzer import StaticAnalyzer
from .config import DEFAULT_CONFIG
from .corpus.static_benchmark import build_benchmark
from .corpus.adversarial import ADVERSARIAL_CORPUS

# Detector configurations to compare (name -> extra techniques beyond default).
CONFIGS = {
    "default": [],
    "default+dynamic": ["dynamic_attribute_access"],
}

THRESHOLDS = [0.0, 0.5, 0.75, 0.85, 0.9, 0.95, 1.01]


def combined_corpus() -> list[dict]:
    """All labeled samples: obfuscation benchmark + adversarial corpus."""
    return build_benchmark() + list(ADVERSARIAL_CORPUS)


def evaluate(extra_techniques: list[str], threshold: float,
             samples: list[dict] | None = None) -> dict:
    """Return recall, frr and raw counts for one detector config + threshold."""
    samples = samples or combined_corpus()
    cfg = dict(DEFAULT_CONFIG)
    cfg["enabled_techniques"] = list(DEFAULT_CONFIG["enabled_techniques"]) + extra_techniques
    cfg["confidence_threshold"] = threshold
    analyzer = StaticAnalyzer(cfg)

    def flagged(code: str) -> bool:
        try:
            return len(analyzer.scan(code)) > 0
        except SyntaxError:
            return False

    dangerous = [s for s in samples if s["dangerous"]]
    benign = [s for s in samples if not s["dangerous"]]
    d_hit = sum(1 for s in dangerous if flagged(s["code"]))
    b_hit = sum(1 for s in benign if flagged(s["code"]))
    return {
        "threshold": threshold,
        "recall": d_hit / len(dangerous),
        "frr": b_hit / len(benign),
        "dangerous_total": len(dangerous),
        "dangerous_hit": d_hit,
        "benign_total": len(benign),
        "benign_hit": b_hit,
    }


def detection_curve() -> dict[str, list[dict]]:
    """For each detector config, a list of points (one per threshold)."""
    samples = combined_corpus()
    return {
        name: [evaluate(extra, t, samples) for t in THRESHOLDS]
        for name, extra in CONFIGS.items()
    }
