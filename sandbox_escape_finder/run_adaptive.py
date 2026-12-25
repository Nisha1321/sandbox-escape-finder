"""Run the automated white-box attacker and report.

    python run_adaptive.py

Searches name-encoding x access-shape combinations against the analyzer (as oracle),
counting candidates that genuinely reach a dangerous dunder yet evade detection.
"""

from __future__ import annotations

from sandbox_escape_finder.adaptive import search


def main() -> None:
    r = search()
    print(f"candidates tested: {r['tested']}")
    print(f"genuine attacks (verifier-confirmed): {r['genuine']}")
    print(f"genuine AND evading the analyzer: {r['evaded']}")
    if r["evaders"]:
        print("evasions found (new detector / corpus candidates):")
        for c in r["evaders"]:
            print(f"  - {c}")
    else:
        print("no genuine-and-evading candidate found for the operators searched: "
              "every verifier-confirmed attack in this space is caught.")


if __name__ == "__main__":
    main()
