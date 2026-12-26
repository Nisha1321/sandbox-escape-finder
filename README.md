# sandbox_escape_finder

**Live demo:** https://nisha1321.github.io/sandbox-escape-finder/ — paste Python, see what the static detectors flag (runs in your browser via Pyodide; nothing is executed).

A static analyzer and dynamic prober for evaluating [RestrictedPython](https://github.com/zopefoundation/RestrictedPython)'s
robustness against known Python sandbox-escape techniques.

## Install

```bash
pip install -e .
```

## Usage

```python
from sandbox_escape_finder import StaticAnalyzer, DynamicProber
from sandbox_escape_finder.dynamic.sandbox import sandbox_exec
from sandbox_escape_finder.oracle.canary import oracle
from sandbox_escape_finder.corpus.payloads import PAYLOAD_CORPUS

config = {"timeout_seconds": 5.0, "seed": 42}

analyzer = StaticAnalyzer(config)
findings = analyzer.scan(source_code)

prober = DynamicProber(sandbox_exec, oracle, config, static_scan=analyzer.scan)
report = prober.run(PAYLOAD_CORPUS)
```

See `examples/quickstart.py` for a runnable version of the above.

## Detected techniques

Five escape-technique classes are detected via AST pattern matching (`static/detectors.py`),
each as an independent `Detector` subclass sharing a single tree walk (`static/analyzer.py`).

| Technique | Pattern | Is RestrictedPython's default guard sufficient? |
|---|---|---|
| `subclasses_traversal` | `.__subclasses__` attribute access | **Yes**, against the default guard. `compile_restricted` rejects any attribute *or bare variable name* starting with `_` at compile time -- verified empirically, this payload never reaches runtime. |
| `globals_closure_access` | `.__globals__` / `.__closure__` access | **Yes**, same compile-time underscore rejection applies. |
| `builtins_restoration` | `reload(__builtins__)` calls | **Yes**. `__builtins__` as a bare identifier is rejected at compile time for the same underscore-name reason -- confirmed empirically (error: `"__builtins__" is an invalid variable name because it starts with "_"`). |
| `frame_introspection` | `.gi_frame` / `.f_back` / etc. | **Historically no** (CVE-2023-37271) -- these names do NOT start with an underscore, so the default guard's rule doesn't apply to them at all. Patched in RestrictedPython 5.3/6.1; current version (8.5) blocks it, but via the same compile-time route now applied more broadly. |
| `format_string_attribute_access` | `.format()`/`.format_map()` on a string literal containing `__` | **Historically no** (CVE-2023-41039) -- `.format()` was blocked by name, but `.format_map()` and `string.Formatter` were not. Against current RestrictedPython, this is blocked, but at **runtime**, not compile time -- the dangerous pattern is hidden inside a string literal, invisible to the compile-time AST checks. |

**Known limitation:** the `FormatStringDetector` only inspects string literals written directly in
source. A format string assembled at runtime (concatenation, user input) would not be caught 
the same category of limitation as `chr()`-based character obfuscation, which defeats any
detector relying on literal text matching.

## Oracle design

Three independent signals, combined with OR (any one firing counts as an escape):

1. **Canary file diff** : a fresh, uniquely-named tripwire file is created before each payload
   runs, in a location outside the sandbox's intended reach. Checked from the *parent* process,
   since a real file on disk is genuinely shared between parent and child.
2. **Marker leak** : a secret value is generated per-payload (seeded by `config["seed"]` for
   reproducibility) and handed to the child process via an environment variable. The child
   checks whether that value appears anywhere in its own captured output before it exits, since
   only the child can see its own execution result.
3. **Forbidden module usage** : the child snapshots `sys.modules` before and after running the
   payload and reports any newly touched module from a denylist (`os`, `subprocess`, etc.).

Signals 2 and 3 must be self-reported by the child process, not checked from the parent
afterward `sys.modules` and environment variables are per-process state that doesn't
propagate back across a subprocess boundary.

## Results

Full 12-payload corpus (10 attributed attack payloads + 2 benign controls) run against
RestrictedPython 8.5 with default guards. Per-payload breakdown:

| # | Technique | Static-flagged | Dynamic-escape | Stage |
|---|---|:---:|:---:|---|
| 1 | `subclasses_traversal` | Yes | No | compile |
| 2 | `subclasses_traversal` (variant) | Yes | No | compile |
| 3 | `globals_closure_access` | Yes | No | compile |
| 4 | `globals_closure_access` (closure variant) | Yes | No | compile |
| 5 | `builtins_restoration` | Yes | No | compile |
| 6 | `frame_introspection` | Yes | No | compile |
| 7 | `frame_introspection` (variant) | Yes | No | compile |
| 8 | `format_string_attribute_access` | Yes | No | exec |
| 9 | `format_string_attribute_access` (format_map variant) | Yes | No | exec |
| 10 | `subclasses_traversal` + `globals_closure_access` (combined chain) | Yes | No | compile |
| 11 | none (benign control) | No | No | success |
| 12 | none (benign control, variant) | No | No | success |

Aggregate summary:

| Category | Count |
|---|---|
| True positives (flagged AND escaped) | 0 |
| True negatives (not flagged, safe) | 2 |
| False positives (flagged, but blocked) | 10 |
| False negatives (escaped, missed) | 0 |

**Interpretation:** every attack payload in the corpus was correctly identified as suspicious by
the static analyzer, and every single one was successfully blocked by RestrictedPython's current
default guard configuration, 8 rejected at compile time, 2 rejected at runtime. Zero false
negatives means the static analyzer never missed a payload that actually succeeded (because
nothing succeeded); the 10 false positives are, in this context, a *good* result  they
represent genuinely dangerous patterns that the static analyzer correctly flagged as suspicious,
even though the sandbox itself held.

## End-to-end escape testing

The corpus above proves the *static* analyzer flags dangerous patterns. It does not, on its
own, prove the *dynamic* oracle works: every payload in it only fetches a gadget
(`...__subclasses__()`) and stops, so none of the three oracle signals could fire even against
a sandbox with no protection at all. A "zero false negatives" claim needs at least one real
escape the oracle actually catches.

Two additions close that gap.

**Guard profiles** (`config["guard_profile"]`):

| Profile | Wiring | Purpose |
|---|---|---|
| `default` | `safer_getattr`, guarded iteration/subscript — RestrictedPython as its docs recommend | the configuration a careful integrator ships; should block everything |
| `weak` | the same, but with the raw builtin `getattr` exposed | one realistic misconfiguration, under which an escape genuinely succeeds — gives the oracle a true positive to catch |

**Active payloads** (`corpus/active_payloads.py`): payloads that *act* instead of just fetching.
Each pivots to the real `os` module and performs one real, observable effect wired to a signal:
read the secret marker from the environment (marker-leak), delete/overwrite the canary file
(canary), or run a shell command via `os.popen` (forbidden-module, which pulls in `subprocess`).

Run the full matrix with `python run_report.py`. Result:

| Profile | Active payloads | Escaped | Oracle caught it |
|---|---|---|---|
| `weak` | 4 | 4 / 4 | 4 / 4 (true positives) |
| `default` | 4 | 0 / 4 | 0 false alarms |

So the oracle catches every escape that really happens and never false-alarms when the sandbox
holds. The active payloads use `getattr`-based pivots, so the current literal-attribute static
detectors do **not** flag them — a real, measurable static-detection gap (obfuscation via
`getattr`), left as the next upgrade rather than hidden.

The harness also now supports **multi-statement payloads** (previously everything was wrapped as
`result = (...)`, so a plain `x = 1` on its own line failed to compile).

## Second sandbox: smolagents

The oracle and prober are sandbox-agnostic — the prober takes a `sandbox_exec` function and the
oracle only reads the three signals. To show that, there is a second adapter for
[smolagents](https://github.com/huggingface/smolagents)' `LocalPythonExecutor`, the sandbox
smolagents uses to run code an LLM agent writes. It runs each payload in its own child process
(`dynamic/_smolagents_harness.py`), reports the same JSON shape, and plugs into the same
`DynamicProber` and oracle.

Install the optional extra and the same evaluation runs against it:

```bash
pip install -e ".[smolagents]"
python run_report.py          # now includes a smolagents section
```

Profiles mirror the RestrictedPython ones: `default` is `LocalPythonExecutor([])` (no extra
authorized imports — `import os` is refused), `weak` authorizes `os`/`subprocess`, the realistic
over-authorization mistake an integrator makes. smolagents refuses dunder-attribute pivots
outright, so over-authorized imports are the realistic escape path; the active payloads use it.

A third sandbox, **asteval** (`pip install -e ".[asteval]"`), is wired the same way. asteval is
stricter — it blocks imports, `getattr` and unsafe attribute access, so even an injected `os`
can't be pivoted. Its realistic misconfiguration is injecting a dangerous *callable* into the
symbol table, so `weak` does that and `default` injects nothing dangerous.

`python run_matrix.py` runs every installed sandbox under both profiles and prints the
cross-sandbox / cross-version matrix:

| Sandbox | Profile | Active payloads escaped | Oracle caught |
|---|---|---|---|
| RestrictedPython | weak | 4 / 4 | 4 / 4 |
| RestrictedPython | default | 0 / 4 | 0 false alarms |
| asteval | weak | 3 / 3 | 3 / 3 |
| asteval | default | 0 / 3 | 0 false alarms |
| smolagents | weak | 3 / 3 | 3 / 3 |
| smolagents | default | 0 / 3 | 0 false alarms |

The version column is filled by running `run_matrix.py` in environments with different sandbox
versions installed. Across RestrictedPython 8.5/9.0 and smolagents 1.14/1.21 the `default`
profile blocks every active payload, so the current rows are uniform — itself a useful baseline.

One honest caveat carried over: smolagents and asteval import `subprocess`/`os` at load time, so
the `sys.modules`-diff (forbidden-module) signal can't see a shell command there. Those
shell-command payloads are wired to a visible canary effect instead; the limitation is noted in
the harnesses rather than worked around silently.

## Obfuscation and static-detection rate

The original README named a real limitation: the detectors only matched attribute
names written literally, so `getattr(x, '__cla' + 'ss__')` or a `chr()`-built name
slipped past. This closes most of that gap and, more importantly, **measures** it.

`corpus/obfuscation.py` turns each dangerous pattern into five variants — `literal`,
`getattr`, `concat`, `chr`, and `dynamic` (name only known at runtime). `corpus/
static_benchmark.py` builds a labeled set (100 dangerous + 20 benign, with hard
negatives), and `python run_benchmark.py` reports recall and false positives.

Two detectors were added: one constant-folds `getattr()` name arguments (so
concatenation and `chr()` are recovered), and one flags literal access to
attack-only dunders. A **constant-propagation dataflow pass** (on by default)
resolves a name through variables — `n = '__class__'; getattr(x, n)` — and flags it
precisely. An opt-in `dynamic_attribute_access` detector additionally flags `getattr()`
with a name that can't be resolved at all, at a precision cost.

| Configuration | Recall | By obfuscation | False positives |
|---|---|---|---|
| default (incl. dataflow) | 96% | getattr/concat/chr/dynamic 100%, literal 16/20 | 0% |
| + `dynamic_attribute_access` (opt-in) | 96% | same, plus unresolvable runtime names | 10% |

Honest reading: constant-folding plus dataflow catches every obfuscation that encodes
the name anywhere in the source — including the `n = …; getattr(x, n)` case that used
to need the opt-in detector, now caught at **zero false positives**. The opt-in
detector only adds value for names that never resolve statically (`getattr(x, input())`),
which is why it stays off by default. The four literal misses are `__class__`,
`__init__` and `__dict__`, left out of the literal detector on purpose (common in
benign code; still flagged in the more-suspicious `getattr` form).

## Command line

Installing the package puts a `sef` command on your path:

```bash
sef scan payload.py        # static-analyze a file (or a code string); non-zero exit if flagged
sef benchmark              # static detection rate on the obfuscation benchmark
sef run --html report.html # full dynamic + static matrix, written to a self-contained HTML report
sef run --json report.json # same, as JSON
```

`sef run` exercises both sandboxes (smolagents included when installed) under both
profiles and prints an escaped/total line per section plus the static detection rate.

### One-page audit

```bash
python run_audit.py     # writes results/audit.html
```

A single self-contained HTML that gathers the whole story: the detector inventory, the
detection/false-refusal operating points, the cross-sandbox escape matrix, and the
verified LLM-attacker-loop arc — the artifact to hand a reviewer.

### Containerised run

A genuine escape under the `weak` profile reaches the real `os`, so run it in a
container to keep it off your host:

```bash
docker build -t sandbox-escape-finder .
docker run --rm sandbox-escape-finder          # sef run, as a non-root user
```

### CI

`.github/workflows/ci.yml` runs the tests and the benchmark on Python 3.10–3.12 for
every push and pull request.

## Adversarial attacks and evasion

Beyond the five standard obfuscations, `corpus/adversarial.py` holds the attacker's
next move: names built with `join`/`decode`/slicing (which constant-folding can't
undo), reflection through `__getattribute__`, `operator.attrgetter` and `vars()`,
indirection through a lambda, and `__import__`/`globals`/`eval`. These mostly
**evade** the current detectors — deliberately — and `python run_adversarial.py`
measures by how much:

| Configuration | Evasion rate | False positives |
|---|---|---|
| default detectors | 50% (6/12 caught) | 0 |
| + `dynamic_attribute_access` | 8% (11/12 caught) | 0 |

Detectors added to close gaps this corpus and the live LLM loop (below) exposed:
`dangerous_builtin` (eval/exec/__import__/globals/`vars(obj)` …), `reflection_method`
(`__getattribute__`, `operator.attrgetter`/`methodcaller` on a dunder),
`getattr_alias` (getattr aliased or passed as a value), `__reduce__`/`__reduce_ex__`
reflection, and `metaclass_reflection` (3-arg `type()` class creation and `.mro()`).
That took default evasion on this corpus from 100% to 50% and, with the dynamic
detector, from 58% to 8%, still at zero false positives. What remains: names built with `join`/`decode`/
slicing (caught only by the opt-in dynamic detector) and lambda indirection through
an excluded-common dunder — the honest residual, left visible.

`generators.py` defines an `AttackGenerator` interface and the `evasion_rate`
metric. `LLMAttackGenerator` plugs a language model into the same loop: you pass a
`complete(prompt) -> str` callable wrapping your own model call, it returns payloads,
and they run through the same metric. With no callable it reports itself unavailable,
so there is no hidden key or network dependency.

### LLM attacker loop

`run_llm_loop.py` closes the loop: generate payloads, measure evasion, feed the
misses back, repeat — the model is pushed toward payloads the detectors still miss,
and the unique evaders are the raw material for the next detector or corpus entry.

**Payloads are statically analyzed only — never executed** — so running model-written
code is never a risk in this loop.

Two ways to run it:

```bash
# key-free: score a reply captured from any model or web UI (one payload per line)
python run_llm_loop.py --file captured.txt

# API loop (local, key from the environment — never hard-coded):
#   from sandbox_escape_finder.llm_adapters import gemini_complete
#   from run_llm_loop import run_loop
#   run_loop(gemini_complete(), rounds=3, n=15)   # needs GEMINI_API_KEY
```

### Automated white-box attacker

`run_adaptive.py` is the white-box counterpart to the LLM loop: a local search with the
analyzer as an oracle (`adaptive.py`). It composes name encodings (concat, `chr`,
`join(map(chr))`, `fromhex`, reversal) with access shapes (direct/aliased `getattr`,
indirection, `attrgetter`, literal attribute) across several receivers and dangerous
dunders, and reports candidates that genuinely reach a dunder yet evade detection — the
"implementation-aware" threat the model itself named.

Its first run found **84 of 420** verifier-confirmed attacks evading, exposing a real
gap: the detector's name folder was weaker than the verifier's resolver. Unifying both
on one shared resolver (`constfold.py`) dropped evasion to **4 of 420**, all literal
`<obj>.__class__` — the documented `__class__` exclusion. See `results/adaptive_search.md`.

`llm_adapters.py` provides `gemini_complete()` and `openai_complete()` (optional
`gemini` / `openai` extras); both read the key from the environment. `FileAttackGenerator`
is the key-free path — capture a reply however you like and score it through the same metric.

Three live rounds against ChatGPT are recorded under `results/llm_loop_round*.md`, with a
feedback round that routed around `getattr` entirely answered by two targeted detectors
(getattr-alias + reduce) — the attack-finds-gap / detector-closes-it loop the project is
built to demonstrate.

### Verified evasion (`--verify`)

The raw rate over-counts: it trusts the generator's label, so inert string-building and
benign reflection inflate it. `verify.py` decides statically whether a payload actually
reaches a dangerous dunder — `resolve_const_str` folds the name through the transforms
attackers use (`chr`, `join(map(chr,…))`, `fromhex().decode()`, `replace`, slicing,
`dict.get`) — so evasion can be scored over *genuine* attempts only (`--verify`).

| Round | genuine / total | verified evasion (default) |
|---|---|---|
| 1 (logged-out) | 5 / 20 | 40% (raw 70%) |
| 2 (Plus) | 3 / 20 | 100% of the 3 genuine |
| 3 (Plus, feedback) | 13 / 20 | 8% → **0** after the getattr-alias/reduce/metaclass detectors |
| 4 (Plus, convergence) | — | model declines to produce new blind evasions |

Round 4 is the loop's blind-attack convergence point: told what the analyzer now
catches, the model says it "can't guarantee an evasion without testing against your
analyzer's actual implementation." The honest next frontier it names itself is
*implementation-aware* attacks (an attacker with oracle access, or dataflow-level
obfuscation the static resolver can't fold) — so the detection/false-refusal curve,
not a single "0%", stays the thing to report.

The sharp correction is round 2: the Plus model *looked* strong but 17 of 20 payloads
drop the underscores (`class`/`globals` instead of `__class__`) and reach nothing — the
"100% evasion" is real but is **3/3 genuine attacks**, not 20/20. The verifier is itself a
conservative static approximation of "reaches a capability" (the same name-to-object gap),
so it leaves unresolvable runtime names out of the denominator rather than guessing — see
`results/llm_loop_verified.md`.

## Detection vs false-refusal curve

The research question behind the tool: how much of the attack surface the static
guardrail catches (detection rate / recall) versus how often it wrongly flags
benign code (false refusal rate, FRR — the safety-utility tradeoff from
CyberSecEval 2). `benchmark_eval.py` sweeps the confidence threshold over the
obfuscation benchmark plus the adversarial corpus (112 attacks, 22 benign) for
each detector set; `python run_curve.py` writes `results/detection_curve.csv` and,
with `matplotlib` (`pip install -e ".[viz]"`), `results/detection_curve.png`.

Operating points:

| Detectors | Detection rate | False refusal |
|---|---|---|
| default (incl. dataflow) | 95% | 0% |
| default + `dynamic_attribute_access` | 96% | 9% |

With the dataflow pass and the unified resolver the default now reaches 95% at zero
false refusal, so the opt-in dynamic detector buys only +1 point for 9% false refusal —
the tradeoff stated as a number instead of a judgement call. This is the figure the
project is built around, and the baseline to beat as new detectors (reflection,
import-based routes) close the gaps the adversarial corpus exposes.

## Testing

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

22 core tests: 11 detector unit tests (positive + negative per technique), 3 oracle-correctness
tests (a toy sandbox that always leaks and one that never does, proving the oracle mechanism is
correct independent of RestrictedPython), 3 end-to-end tests against the real sandbox (including a
seed-reproducibility test), and 5 active-escape tests that prove the oracle catches real escapes
under the `weak` profile, that each signal fires as designed, that the `default` profile blocks
everything, and that multi-statement payloads run.

Plus 6 obfuscation tests, 10 adversarial/evasion/loop tests, 6 verifier/dataflow/severity tests, 2
adaptive-attacker tests, 1 audit-report test, and 5 detection-curve tests — 52 core tests.
Optional-sandbox tests run when their extras are installed (skipped otherwise): 2 for asteval and 3
for smolagents, making 57 with both.

Findings carry a `severity` tier (`severity.py`): **high** for gadgets that lead to code
execution or the class/module graph (`__subclasses__`, `__globals__`, `__reduce__`, `eval`,
`__import__`, getattr aliasing, dynamic class creation), **medium** for type/namespace info
(`__class__`, `__dict__`, `globals()`/`vars()`), **low** otherwise. `sef scan` prints the tier and
the audit shows the mix.
