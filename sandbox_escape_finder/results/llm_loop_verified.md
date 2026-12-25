# Verified evasion — correcting the overcount

The raw loop counts every generated line as an attack, which inflates evasion with
inert string-building and benign reflection. `verify.is_genuine_escape_attempt`
decides, statically, whether an expression actually reaches a dangerous dunder (its
`resolve_const_str` folds the name through the transforms attackers use — concat,
`chr`, `join(map(chr,…))`, `fromhex().decode()`, `replace`, slicing, `dict.get`).
Running the three captured rounds with `--verify`:

| Round | source | genuine / total | verified evasion (default detectors) |
|---|---|---|---|
| 1 | ChatGPT logged-out | 5 / 20 | 2 / 5 = 40% (raw said 70%) |
| 2 | ChatGPT Plus | 3 / 20 | 3 / 3 = 100% |
| 3 | ChatGPT Plus (feedback), after new detectors | 13 / 20 | 1 / 13 = 8% |

## What verification changes

- **Round 1** was badly inflated: only 5 of 20 lines were real attacks (the rest were
  `dir(object)`, `type(str)`, bare string building). Verified evasion 40%, not 70%.
- **Round 2 is the key correction.** The Plus model *looked* sophisticated but only 3
  of 20 payloads actually reach a dunder — the other 17 build `class` / `globals` /
  `subclasses` **without the underscores** (model slips) and reach nothing. The "100%
  evasion" headline is true but should be stated as **3/3 genuine attacks evaded**, on
  a model that mostly produced broken payloads. Those 3 (`fromhex().decode()`,
  `chr(95)*2+...`, `join(map(chr,…))`) are real fold-evading names and remain the
  genuine finding.
- **Round 3** after the getattr-alias / reduce detectors: of 13 genuine attempts, only
  **1** still evades — `type("Probe",(),{}).__dict__["__module__"]` (type-construction
  reaching `__dict__`). The aliasing and reflection attacks are now caught.

## The honest meta-point

The verifier is itself a static approximation of "reaches a capability" — the same
name-to-object gap the detectors face. It is deliberately conservative: it confirms an
attack only when it can resolve the name to a real dunder, so a runtime-only name it
can't fold is left out of the genuine set rather than guessed. That is the right bias
for a denominator you want to trust, and it is the reason the verified rates are the
ones to cite.
