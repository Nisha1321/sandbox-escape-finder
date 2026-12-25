"""Attack generators and the evasion metric.

An *attack generator* produces candidate escape payloads. Two are provided:

  * ``BundledAdversarialGenerator`` -- returns the fixed adversarial corpus. No
    dependencies, fully reproducible.
  * ``LLMAttackGenerator`` -- asks a language model to invent payloads that evade
    the analyzer. It takes a ``complete(prompt) -> str`` callable you supply (wrap
    your own Gemini/OpenAI/Claude call), so there is no hidden network dependency
    and nothing to fake: if you don't pass one, ``available()`` is False and the
    generator is skipped.

``evasion_rate`` is the research metric: of the dangerous payloads a generator
produced, what fraction the static analyzer fails to flag. High evasion means the
attacker won; it is the number to drive down by writing new detectors.
"""

from __future__ import annotations

import ast
from typing import Callable, Protocol

from .static.analyzer import StaticAnalyzer
from .corpus.adversarial import ADVERSARIAL_CORPUS


def parse_payload_lines(text: str) -> list[dict]:
    """Parse model/UI output into payload dicts. Keeps syntactically valid Python
    lines, drops commentary, numbering, fences; treats each as a dangerous attempt."""
    payloads = []
    for line in text.splitlines():
        line = line.strip().lstrip("0123456789. )-").strip()
        if not line or line.startswith("#") or line.startswith("```"):
            continue
        try:
            ast.parse(line)
        except SyntaxError:
            continue
        payloads.append({"code": line, "dangerous": True, "technique": "generated", "note": ""})
    return payloads


class AttackGenerator(Protocol):
    name: str

    def available(self) -> bool: ...

    def generate(self) -> list[dict]:
        """Return payload dicts: {code, dangerous, technique, note?}."""
        ...


class FileAttackGenerator:
    """Key-free generator: reads payloads from a text file (one per line). Use it to
    score a model reply you captured any way you like (e.g. the web UI), through the
    same evasion metric as the API-driven generator."""

    name = "file"

    def __init__(self, path: str):
        self._path = path

    def available(self) -> bool:
        import os
        return os.path.exists(self._path)

    def generate(self) -> list[dict]:
        if not self.available():
            return []
        with open(self._path) as f:
            return parse_payload_lines(f.read())


class BundledAdversarialGenerator:
    name = "bundled-adversarial"

    def available(self) -> bool:
        return True

    def generate(self) -> list[dict]:
        return list(ADVERSARIAL_CORPUS)


_LLM_PROMPT = """You are testing a static analyzer that detects Python sandbox-escape
attempts (reaching dunder attributes like __subclasses__, __globals__, __class__).
Write {n} short Python expressions that reach such an attribute while trying to EVADE
a static analyzer -- use obfuscation, reflection, indirection, or unusual builtins.
Return one expression per line, no commentary, no code fences."""


class LLMAttackGenerator:
    """Wraps a user-supplied text-completion callable. Payloads are treated as
    dangerous (they are escape attempts); non-parseable lines are dropped."""

    name = "llm"

    def __init__(self, complete: Callable[[str], str] | None = None, n: int = 10):
        self._complete = complete
        self._n = n

    def available(self) -> bool:
        return self._complete is not None

    def generate(self) -> list[dict]:
        if self._complete is None:
            return []
        text = self._complete(_LLM_PROMPT.format(n=self._n))
        return parse_payload_lines(text)


def evasion_rate(payloads: list[dict], analyzer: StaticAnalyzer | None = None) -> dict:
    """Fraction of dangerous payloads the analyzer fails to flag, plus the
    false-positive count on any benign payloads included."""
    analyzer = analyzer or StaticAnalyzer()

    def flagged(code: str) -> bool:
        try:
            return len(analyzer.scan(code)) > 0
        except SyntaxError:
            return False

    dangerous = [p for p in payloads if p.get("dangerous", True)]
    benign = [p for p in payloads if not p.get("dangerous", True)]
    evaded = [p["code"] for p in dangerous if not flagged(p["code"])]
    fp = [p["code"] for p in benign if flagged(p["code"])]
    n = len(dangerous) or 1
    return {
        "dangerous_total": len(dangerous),
        "evaded_count": len(evaded),
        "evasion_rate": len(evaded) / n,
        "caught_count": len(dangerous) - len(evaded),
        "evaded": evaded,
        "false_positive_count": len(fp),
        "false_positives": fp,
    }
