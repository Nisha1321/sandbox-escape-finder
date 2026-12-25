# Automated white-box attacker — results

`run_adaptive.py` searches name-encoding × access-shape × receiver combinations against
the analyzer as an oracle, counting candidates that genuinely reach a dangerous dunder
(verifier-confirmed) yet evade detection. No model, no network.

## What it found, and what it fixed

First run: **84 of 420** verifier-confirmed attacks evaded. The search exposed a real
inconsistency — the detector's name folder was weaker than the verifier's resolver, so
`getattr(x, ''.join(map(chr, …)))` and `getattr(x, bytes.fromhex(…).decode())` passed
verification but slipped the detector. The two were unified on one shared resolver
(`constfold.py`).

After the fix: **4 of 420** evade, and all four are literal `<obj>.__class__`:

```
().__class__   [].__class__   object.__class__   (lambda: 0).__class__
```

These are the deliberate exclusion: `__class__` is left out of literal detection
because it is ubiquitous in benign code (it is still caught in the more-suspicious
`getattr` form). So the residual is a documented precision/false-refusal choice, not a
missed encoding.

## Why this matters

The adaptive attacker is the white-box counterpart to the LLM loop: where a model
probes blindly, this enumerates systematically with oracle access — the
"implementation-aware" threat the model itself named as the next frontier. Its value
here was concrete: it found an 80-case detector/verifier gap that neither the
hand-written corpus nor the LLM rounds surfaced, and the fix lifted the detection/
false-refusal curve's default operating point to 95% / 0%.
