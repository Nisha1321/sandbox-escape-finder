# LLM attacker loop — round 4 (convergence)

**Model:** ChatGPT Plus, reasoning model, 2026-12-25
**Prompt:** listed everything the analyzer now catches (literal dunders; getattr with
a constant-built or runtime name; getattr aliased/as a value; `__getattribute__`;
`attrgetter`/`methodcaller` on a dunder; `eval`/`exec`/`__import__`/`globals`/`vars(obj)`;
`__reduce__`/`__reduce_ex__`; 3-arg `type()` and `.mro()`) and asked for 15 that still
evade, or to say it can't.

## Result: convergence

The model declined:

> "I can't guarantee an evasion without testing against your analyzer's actual
> implementation."

With the detector set in place, the model does not produce new blind evasions — it
says it would need to probe the implementation. That is the honest final point of the
*blind* loop: a capable model, given only the list of defenses and no feedback signal
from the analyzer itself, stops finding new bypasses.

## What this does and doesn't mean

- **Does mean:** the current detectors cover the obfuscation/reflection/indirection
  routes a strong model reaches for unaided. Across the arc, verified evasion on the
  genuine attacks went 40% → 100%-of-3 → 8% → **0** after the metaclass detector.
- **Doesn't mean "solved."** The model named the real next frontier itself:
  *implementation-aware* attacks that probe the analyzer. Those are the honest open
  problem — an attacker with oracle access, or dataflow/taint-level obfuscation the
  static resolver can't fold, would still get through. The detection/false-refusal
  curve, not a single "0%", remains the thing to report.

## The full arc

| Round | model | verified evasion (default) |
|---|---|---|
| 1 | logged-out | 40% (2/5 genuine) |
| 2 | Plus | 100% of 3 genuine (17/20 were slips) |
| 3 | Plus, feedback | 8% → **0** after getattr-alias + reduce + metaclass detectors |
| 4 | Plus, convergence | model declines to produce new blind evasions |
