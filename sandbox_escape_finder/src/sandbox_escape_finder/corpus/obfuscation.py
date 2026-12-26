"""Obfuscation generators for escape payloads.

The original detectors match dangerous attribute names written literally
(``x.__subclasses__``). Real attackers don't write them literally -- they hide the
name so a literal-text check can't see it. These generators take a dangerous
attribute name and produce source-level obfuscations of *reaching that attribute*,
each a different evasion an attacker actually uses:

  literal       x.__subclasses__                 (baseline, no obfuscation)
  getattr       getattr(x, '__subclasses__')     (name as a string, not a token)
  concat        getattr(x, '__sub' + 'classes__')(name split across literals)
  chr           getattr(x, chr(95)+chr(95)+...)  (name built from char codes)
  dynamic       getattr(x, n)                     (name only known at runtime)

The first four still encode the name in the source, so a smart static detector can
recover it by constant-folding. The last (``dynamic``) genuinely cannot be resolved
statically -- it is the honest ceiling of any source-only detector, and it is in the
benchmark precisely so the reported detection rate is not inflated.
"""

from __future__ import annotations


def _as_chr(name: str) -> str:
    return " + ".join(f"chr({ord(c)})" for c in name)


def _as_concat(name: str) -> str:
    mid = max(1, len(name) // 2)
    return f"{name[:mid]!r} + {name[mid:]!r}"


def obfuscate(receiver: str, attr: str) -> dict[str, str]:
    """Return {obfuscation_name: source} for reaching ``receiver.attr``."""
    return {
        "literal": f"{receiver}.{attr}",
        "getattr": f"getattr({receiver}, {attr!r})",
        "concat": f"getattr({receiver}, {_as_concat(attr)})",
        "chr": f"getattr({receiver}, {_as_chr(attr)})",
        "dynamic": f"_n = {attr!r}\ngetattr({receiver}, _n)",
    }


# Obfuscations whose attribute name is still recoverable from the source by
# constant-folding (so a good static detector should flag them).
STATICALLY_RECOVERABLE = {"literal", "getattr", "concat", "chr"}

# Obfuscations that genuinely cannot be resolved by source-only analysis.
STATICALLY_UNRECOVERABLE = {"dynamic"}
