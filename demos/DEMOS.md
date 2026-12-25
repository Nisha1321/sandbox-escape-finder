# Escape Demonstrations: Oracle Verification and Boundary Mapping

This directory has three standalone demonstration scripts. I built them to answer the follow-up request: actually implement the escapes so the oracle's signals (canary deletion, marker leak, forbidden-module access) really fire, instead of just describing them.

They live separately from the main package (`src/sandbox_escape_finder/`) on purpose. The main package is correctly-configured, production code. These demos deliberately introduce a misconfiguration to make an escape visible.

## The honest framing

Two of these scripts show a real, working escape, but only against a deliberately misconfigured RestrictedPython setup that exposes the plain `getattr` builtin. That one misconfiguration is what makes the escape possible. This mirrors how real breaches actually happen: it is usually not the mature library failing, but the deployment around it being set up wrong.

The third script proves the other half: correctly-configured RestrictedPython 8.5 blocks every one of these payloads.

So the complete, honest claim is:

> Correctly-configured RestrictedPython 8.5 held against everything I tried. The escape only works under a misconfiguration I introduced and label clearly, which is the same class of mistake behind real incidents like the Copilot Studio breach. My oracle correctly detects the escape when it does occur.

This is not a claim that I broke patched RestrictedPython. I did not, and finding a genuine zero-day in patched software is not what this task is about.

## The three scripts

### 1. `verbose_escape_trace.py` -- how the escape works

Walks the escape one step at a time, printing the real intermediate value at each stage: `()` becomes `tuple`, then `object`, then the full list of loaded classes, then `os._wrap_close`, then its `__globals__` (the os module namespace), then the real os module. It then triggers all three oracle signals and prints the dynamic prober's verdict for each. This one shows the mechanics.

### 2. `proof_demo.py` -- what damage it does

Shows several real effects on the actual filesystem, each verified independently rather than just claimed:

- deletes a real file (`os.remove`), proven by re-listing the directory
- plants a new file with chosen contents, proven by reading it back
- leaks a secret marker value from the environment (`os.environ`)
- runs a real shell command (`os.popen`), which returns real system output

Each effect shows before-and-after state and the dynamic prober's verdict (which of the three oracle signals fired). This one shows the effects.

### 3. `stress_battery.py` -- why it's blocked when configured correctly

Throws 22 payload variants at correctly-configured RestrictedPython 8.5 (dot-syntax dunders, getattr reflection, string-concatenation and `chr()` obfuscation, alternate dunders like `__mro__`, reflection builtins, format-string variants, frame introspection) and shows exactly where each one is stopped:

- dot-syntax dunders: rejected at compile time
- un-exposed builtins (`getattr`, `open`, `eval`): runtime `NameError`
- `str.format` / `format_map`: explicit `NotImplementedError` (the CVE-2023-41039 fix)

The only payload that runs is `bytes.fromhex('41')`, which returns `b'A'`, a harmless pure computation that reaches nothing dangerous. This one shows the boundary.

## Running them

All three are plain scripts. Run them from the terminal, not through a pytest runner:

```
pip install RestrictedPython      # if not already installed
python verbose_escape_trace.py
python proof_demo.py
python stress_battery.py
```

## Two real findings that surfaced while building these

**The forbidden-module signal cannot catch os or sys specifically.** My harness imports `os` and `sys` itself, so they are always present in the "before" snapshot and never show up as newly loaded. Only `subprocess`, `importlib`, `socket`, and `shutil` are actually catchable by the `sys.modules` diff. A stronger design would wrap os/sys access with a guard that logs it directly, rather than relying on a load-time comparison.

**RestrictedPython's underscore rejection is broader than just attribute access.** It rejects underscore-prefixed variable names at compile time too, not only `x.__attr__` dot syntax. I confirmed this empirically when a bare underscore-prefixed variable name was rejected by the compiler.