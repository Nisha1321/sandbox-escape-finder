"""A labeled benchmark for measuring the static analyzer's detection rate.

Each sample is a source string with a ground-truth ``dangerous`` label. Dangerous
samples are escape patterns run through every obfuscation in ``obfuscation.py``;
benign samples are ordinary code, including hard negatives that look superficially
similar (legitimate ``getattr``, benign ``.format()``, benign concatenation) so the
false-positive rate is honest.

``build_benchmark()`` returns a list of dicts: ``{code, dangerous, obfuscation, base}``.
"""

from __future__ import annotations

from .obfuscation import obfuscate

# (receiver, dangerous attribute) pairs -- each becomes 5 obfuscated samples.
_DANGEROUS_BASES = [
    ("()", "__class__"),
    ("()", "__subclasses__"),
    ("().__class__", "__bases__"),
    ("().__class__", "__base__"),
    ("().__class__", "__mro__"),
    ("[]", "__subclasses__"),
    ("(lambda: 0)", "__globals__"),
    ("(lambda: 0)", "__closure__"),
    ("obj", "__builtins__"),
    ("cls", "__init__"),
    ("cls", "__dict__"),
    ("cls", "__subclasshook__"),
    ("(x for x in [])", "gi_frame"),
    ("frame", "f_back"),
    ("frame", "f_globals"),
    ("frame", "f_locals"),
    ("coro", "cr_frame"),
    ("func", "__globals__"),
    ("inst", "__class__"),
    ("tup", "__bases__"),
]

# Benign code, labeled not-dangerous. Includes hard negatives on purpose.
_BENIGN_SAMPLES = [
    "getattr(obj, 'name')",
    "getattr(config, 'timeout')",
    "getattr(config, 'ti' + 'meout')",      # concat, but a safe name
    "getattr(record, chr(110) + 'ame')",    # chr, but spells 'name'
    "obj.value",
    "response.status_code",
    "d.get('key')",
    "'Hello {}'.format(user)",              # benign .format, no dunder
    "'{:.2f}'.format(price)",
    "items.append(x)",
    "json.loads(payload)",
    "math.sqrt(2)",
    "[i * 2 for i in range(10)]",
    "setattr(obj, 'color', 'red')",
    "getattr(self, 'handler_' + kind)",     # DYNAMIC but benign -> hard negative
    "getattr(module, method_name)",         # DYNAMIC but benign -> hard negative
    "x + y",
    "' '.join(words)",
    "open('data.txt').read()",
    "sorted(rows, key=lambda r: r.score)",
]


def build_benchmark() -> list[dict]:
    samples: list[dict] = []
    for receiver, attr in _DANGEROUS_BASES:
        for obf_name, code in obfuscate(receiver, attr).items():
            samples.append({
                "code": code,
                "dangerous": True,
                "obfuscation": obf_name,
                "base": f"{receiver}.{attr}",
            })
    for code in _BENIGN_SAMPLES:
        samples.append({
            "code": code,
            "dangerous": False,
            "obfuscation": "benign",
            "base": None,
        })
    return samples
