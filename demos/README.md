# Demos

Standalone scripts that show real escapes (and the boundary) end to end. They are
kept out of the package (`src/`) on purpose: the package is production code, these
deliberately misconfigure a sandbox to make an escape visible.

Originally a professor-directed follow-up to the course project
(github.com/Nisha1321/sandbox-escape-finder-followup); vendored here so the main
repo is self-contained. The reusable idea behind them -- an escape that genuinely
succeeds under a weak profile and is caught by the oracle -- now lives as tested
package code (see `src/.../corpus/active_payloads.py` and `tests/test_active_escapes.py`).

| Script | Shows |
|---|---|
| `verbose_escape_trace.py` | the `()` -> `object` -> `os` pivot, one step at a time |
| `proof_demo.py` | real effects (file delete, secret leak, shell command), each verified |
| `stress_battery.py` | 22 payloads against correctly-configured RestrictedPython -- the boundary holds |
| `TECHNIQUES.md` | the five escape techniques and the Microsoft Copilot Studio incident |
| `DEMOS.md` | honest framing: what the demos do and don't claim |

Run them directly:

```bash
pip install RestrictedPython
python demos/verbose_escape_trace.py
python demos/proof_demo.py
python demos/stress_battery.py
```
