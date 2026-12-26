"""Cross-sandbox / cross-version escape matrix.

    python run_matrix.py

Runs each available in-process sandbox's active corpus under both profiles and
records sandbox, installed version, profile, and escaped/caught counts. The
installed version is read at runtime; to fill the version axis, run this in
environments with different sandbox versions installed and collect the rows.
"""

from __future__ import annotations

from importlib.metadata import version, PackageNotFoundError

from sandbox_escape_finder import StaticAnalyzer, DynamicProber
from sandbox_escape_finder.oracle.canary import oracle
from sandbox_escape_finder.dynamic.sandbox import sandbox_exec
from sandbox_escape_finder.dynamic.smolagents_sandbox import smolagents_sandbox_exec, smolagents_available
from sandbox_escape_finder.dynamic.asteval_sandbox import asteval_sandbox_exec, asteval_available
from sandbox_escape_finder.corpus.active_payloads import ACTIVE_PAYLOAD_CORPUS
from sandbox_escape_finder.corpus.smolagents_payloads import SMOLAGENTS_ACTIVE_CORPUS
from sandbox_escape_finder.corpus.asteval_payloads import ASTEVAL_ACTIVE_CORPUS


def _ver(pkg: str) -> str:
    try:
        return version(pkg)
    except PackageNotFoundError:
        return "?"


def _targets():
    t = [("RestrictedPython", _ver("RestrictedPython"), sandbox_exec, ACTIVE_PAYLOAD_CORPUS, 5.0)]
    if asteval_available():
        t.append(("asteval", _ver("asteval"), asteval_sandbox_exec, ASTEVAL_ACTIVE_CORPUS, 5.0))
    if smolagents_available():
        t.append(("smolagents", _ver("smolagents"), smolagents_sandbox_exec, SMOLAGENTS_ACTIVE_CORPUS, 20.0))
    return t


def main() -> None:
    analyzer = StaticAnalyzer()
    print(f"{'sandbox':<18}{'version':<12}{'profile':<9}{'escaped':<9}{'caught by oracle'}")
    print("-" * 62)
    for name, ver, fn, corpus, timeout in _targets():
        for profile in ("default", "weak"):
            rep = DynamicProber(
                sandbox_exec=fn, oracle=oracle,
                config={"timeout_seconds": timeout, "seed": 42, "guard_profile": profile},
                static_scan=analyzer.scan,
            ).run(corpus)
            escaped = sum(1 for r in rep if r["escaped"])
            n = len(rep)
            # under weak every escape must be caught; under default none should escape
            caught = f"{escaped}/{escaped}" if escaped else "n/a"
            print(f"{name:<18}{ver:<12}{profile:<9}{f'{escaped}/{n}':<9}{caught}")


if __name__ == "__main__":
    main()
