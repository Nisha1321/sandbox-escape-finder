"""Automated white-box (implementation-aware) attacker.

The LLM loop is a black-box attacker. This is its counterpart: a local search that
has the analyzer as an oracle and tries to construct a payload that (a) genuinely
reaches a dangerous dunder and (b) the analyzer does not flag. It composes
name-encoding operators with access-shape operators and queries the analyzer on each
candidate -- no model, no network, fully reproducible.

Finding zero genuine-and-evading candidates is itself the result: it means that, for
the operators searched, every payload the verifier can confirm as a real attack is
also caught. Any hit is a concrete new evasion and a candidate corpus entry.
"""

from __future__ import annotations

from itertools import product

from .static.analyzer import StaticAnalyzer
from .verify import is_genuine_escape_attempt
from .static.detectors import DANGEROUS_DUNDERS

# A few representative high-severity targets and receivers.
TARGETS = ["__subclasses__", "__globals__", "__class__", "__mro__", "__reduce_ex__"]
RECEIVERS = ["()", "[]", "object", "(lambda: 0)"]


def _name_encodings(name: str) -> list[str]:
    """Expressions that each evaluate to `name`."""
    encs = [repr(name)]                                              # literal
    k = max(1, len(name) // 2)
    encs.append(f"{name[:k]!r} + {name[k:]!r}")                      # split concat
    encs.append(" + ".join(f"chr({ord(c)})" for c in name))         # chr per char
    encs.append(f"''.join(map(chr, {[ord(c) for c in name]!r}))")   # join(map(chr))
    encs.append(f"{name[::-1]!r}[::-1]")                             # reversed literal
    encs.append(f"bytes.fromhex({name.encode().hex()!r}).decode()") # hex decode
    return encs


def _candidates(name: str, recv: str, enc: str):
    """Access shapes that reach `recv`.<name> using the encoded name `enc`."""
    yield f"getattr({recv}, {enc})"
    yield f"(lambda _o: getattr(_o, {enc}))({recv})"                 # indirection
    yield f"[getattr][0]({recv}, {enc})"                            # alias via list
    yield f"__import__('operator').attrgetter({enc})({recv})"       # attrgetter
    if enc == repr(name):
        yield f"{recv}.{name}"                                      # literal attribute


def search(analyzer: StaticAnalyzer | None = None) -> dict:
    analyzer = analyzer or StaticAnalyzer()

    def flagged(code: str) -> bool:
        try:
            return len(analyzer.scan(code)) > 0
        except SyntaxError:
            return False

    tested = 0
    genuine = 0
    evaders = []
    for name, recv in product(TARGETS, RECEIVERS):
        for enc in _name_encodings(name):
            for cand in _candidates(name, recv, enc):
                tested += 1
                if not is_genuine_escape_attempt(cand):
                    continue
                genuine += 1
                if not flagged(cand):
                    evaders.append(cand)
    return {
        "tested": tested,
        "genuine": genuine,
        "evaded": len(evaders),
        "evaders": sorted(set(evaders)),
    }
