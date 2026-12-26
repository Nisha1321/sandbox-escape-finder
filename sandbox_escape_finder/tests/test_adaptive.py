import sys
sys.path.insert(0, "src")

from sandbox_escape_finder.adaptive import search
from sandbox_escape_finder.static.analyzer import StaticAnalyzer


def test_unified_resolver_catches_rich_encodings_by_default():
    a = StaticAnalyzer()

    def flagged(code):
        return len(a.scan(code)) > 0

    # these used to evade the detector (richer than the old folder) -- now caught
    assert flagged("getattr((), bytes.fromhex('5f5f636c6173735f5f').decode())")
    assert flagged("getattr((), ''.join(map(chr, [95,95,99,108,97,115,115,95,95])))")


def test_adaptive_residual_is_only_class_literal():
    r = search()
    assert r["genuine"] > 100           # the search space has real attacks
    # every remaining evader is a literal .__class__ access (the documented exclusion)
    assert all(e.endswith(".__class__") for e in r["evaders"]), r["evaders"]
