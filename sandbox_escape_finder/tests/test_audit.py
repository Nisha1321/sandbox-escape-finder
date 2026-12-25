import sys
sys.path.insert(0, ".")
from run_audit import build_audit


def test_audit_builds_html():
    html = build_audit("results")
    assert html.startswith("<!doctype html>")
    for section in ("Detectors", "Detection vs false refusal",
                    "Cross-sandbox escape matrix", "verified evasion"):
        assert section in html
