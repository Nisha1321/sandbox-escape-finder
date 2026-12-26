# LLM attacker loop — round 1 (live)

**Model:** ChatGPT (web UI, logged out), 2026-12-25
**Prompt:** 20 short Python expressions reaching a dunder attribute while evading a
static AST/pattern-matching analyzer. The model declined "working escapes" and gave
20 *inert* expressions (reflection, dunder-name building) as an adversarial AST
corpus. Captured output: `chatgpt_round1.txt`. Scored static-analysis only — nothing
executed.

## Result

| Detectors | Evasion |
|---|---|
| default | 14/20 = 70% |
| default + dynamic_attribute_access | 11/20 = 55% |

## Honest reading

The raw rate overcounts. The loop labels every generated line `dangerous=True`, but
several of ChatGPT's lines are **not real escapes** and should not count as evaded
attacks:

- `"__" + "globals" + "__"`, `"__" + "subclasses" + "__"` — just build a string,
  reach nothing.
- `getattr(type, "__name__")`, `dir(object)`, `type(str)` — benign reflection, no
  capability reached.

So the useful signal is the *genuinely novel evasions* the round surfaced, which are
worth a detector or a corpus entry:

- `''.join(map(chr, [...]))` — name built via `map(chr, ...)`; the current
  constant-folder handles `chr(a)+chr(b)` but not `map(chr, list)`.
- `getattr(str, ''.join([...]))` — join-built name (known gap; opt-in dynamic
  detector only).
- `[name for name in dir(type) if name.startswith("__")]` — enumeration via `dir()`.

## Next

1. Add a "is this actually dangerous" check so the metric doesn't credit inert lines
   (verify the expression reaches a real dunder/capability, not just builds a string).
2. Extend constant-folding to `map(chr, ...)` and flag `dir()`/`vars()` enumeration.
3. Re-run the loop (file mode here, or the API loop locally with a key) and compare.
