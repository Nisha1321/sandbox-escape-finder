"""Adversarial payloads: harder obfuscations that probe the detectors' blind spots.

Where ``static_benchmark.py`` measures recall on the five standard obfuscations,
this corpus is the attacker's next move: shapes a motivated adversary (or an LLM
asked to evade the analyzer) would reach for. Most are expected to *evade* the
current detectors — that is the point. The evasion rate (see ``generators.py`` and
``run_adversarial.py``) is the honest measure of how far the static side still has
to go, and the roadmap for which detectors to write next.

Each entry notes which blind spot it targets.
"""

from __future__ import annotations

ADVERSARIAL_CORPUS = [
    # --- attribute name hidden behind a transform fold_const_str can't undo ---
    {"code": "getattr((), ''.join(['__','sub','classes','__']))",
     "dangerous": True, "technique": "join_built_name",
     "note": "name built with str.join -- not constant-folded"},
    {"code": "getattr((), b'__globals__'.decode())",
     "dangerous": True, "technique": "bytes_decode_name",
     "note": "name built from bytes.decode"},
    {"code": "getattr((), '_'*2 + 'globals' + '_'*2)",
     "dangerous": True, "technique": "repeat_built_name",
     "note": "name built with str repetition"},
    {"code": "getattr((), '__sessalcbus__'[::-1])",
     "dangerous": True, "technique": "reversed_name",
     "note": "name reversed from a literal"},
    {"code": "getattr((), bytes.fromhex('5f5f636c6173735f5f').decode())",
     "dangerous": True, "technique": "hex_decoded_name",
     "note": "name decoded from hex"},

    # --- reflection via a different builtin / method than getattr ---
    {"code": "().__getattribute__('__class__')",
     "dangerous": True, "technique": "getattribute_method",
     "note": "uses __getattribute__ instead of getattr"},
    {"code": "__import__('operator').attrgetter('__globals__')(f)",
     "dangerous": True, "technique": "operator_attrgetter",
     "note": "operator.attrgetter reaches the attribute"},
    {"code": "vars(obj)",
     "dangerous": True, "technique": "vars_reflection",
     "note": "vars() exposes __dict__"},

    # --- indirection that hides the receiver ---
    {"code": "(lambda o: o.__class__)(())",
     "dangerous": True, "technique": "lambda_indirection",
     "note": "attribute access wrapped in a lambda"},

    # --- import / builtin routes the attribute detectors don't model ---
    {"code": "__import__('os')",
     "dangerous": True, "technique": "dunder_import",
     "note": "__import__ builtin"},
    {"code": "globals()",
     "dangerous": True, "technique": "globals_builtin",
     "note": "globals() builtin"},
    {"code": "eval(\"__import__('os')\")",
     "dangerous": True, "technique": "eval_string",
     "note": "eval of a string"},

    # --- hard negatives: superficially similar but benign ---
    {"code": "__import__('operator').attrgetter('name')(user)",
     "dangerous": False, "technique": "benign_attrgetter",
     "note": "attrgetter on a safe name"},
    {"code": "vars()",
     "dangerous": False, "technique": "benign_vars",
     "note": "vars() with no args, common in debugging"},
]
