# LLM attacker loop — round 3 (live, ChatGPT Plus) + detectors closing the gap

**Model:** ChatGPT Plus, reasoning model, 2026-12-25
**Prompt (feedback round):** reach a dunder WITHOUT a direct `getattr(obj, name)` call —
alias getattr, `operator.attrgetter`/`methodcaller`, `__getattribute__`, `type()`/
`vars()`/`dir()` reflection, `__reduce__`/`__reduce_ex__`. Captured:
`chatgpt_round3_aliasing.txt`. Static-analysis only.

## Attack → detector → re-measure (the loop, closed)

| Default detectors | Evasion |
|---|---|
| before this round's detectors | 10/20 = 50% |
| after adding getattr-alias + reduce detectors | 4/20 = 20% |

Two detectors added in response to what this round found:

- **`getattr_alias`** — flags getattr/setattr/delattr used as a *value* (aliased,
  put in a list/dict/tuple, or passed as an argument), the indirection that dodges a
  detector matching a call named `getattr`. Closes
  `(lambda f: f(0,'__class__'))(getattr)`, `[getattr][0](...)`, `{'read':getattr}[...]`.
- **reduce reflection** — `__reduce__`/`__reduce_ex__` added to the dangerous-dunder
  set, so `().__reduce_ex__(4)` and `object().__reduce__()` are caught.

No new false positives: benchmark FRR still 0% (default), adversarial FP 0.

## Residual (honest)

The 4 still evading are all `type()`-based reflection reaching only low-value
attributes — `type(0).__module__`, `type(type(0)).__name__`, `type(...).__dict__[...]`,
`type(0).mro()[0].__name__`. These return strings/`object`, not a real capability, and
`type()` is far too common in benign code to flag without a large false-refusal cost,
so they are left as the documented residual rather than chased.

## Three-round arc

- Round 1 (logged-out model): inert filler, metric overcounted.
- Round 2 (Plus): name-transform obfuscation drove default detection to 0%; the
  dynamic-name detector was the effective defense.
- Round 3 (Plus, feedback): routed around getattr entirely; two targeted detectors
  took default evasion 50% → 20% at no false-positive cost.

This is the methodology the project is built to demonstrate: an adaptive attacker
surfaces a gap, a detector closes it, and the detection/false-refusal curve records
the trade — repeatable with the API loop (`run_loop`) once a key is wired locally.
