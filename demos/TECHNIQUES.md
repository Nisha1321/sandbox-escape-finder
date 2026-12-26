# The Five Escape Techniques

**Follow-up submission SandboxEscapeFinder**


## Why these techniques exist

All five exploit the same property: **Python is deeply introspective.** Objects
can reach their own type, their parent classes, the namespace a function came
from, even the live frames of the code that called them. That flexibility is
what makes Python powerful, and it's exactly what makes sandboxing it hard
an attacker uses *legal* introspection to reach what the sandbox tried to hide.

Each technique targets a **different weak point**, which is why all five are
needed to test a sandbox properly:

| # | Technique | What it is  | Why an attacker picks it |
|---|---|---|---|
| 1 | `__subclasses__` traversal | climb `object` → list every loaded class → find `os` | needs **zero** starting access works from a bare `()` |
| 2 | `__globals__` / `__closure__` | read a function's home namespace | escalates from **any** function the sandbox hands you |
| 3 | `__builtins__` restoration | `reload(__builtins__)` restores deleted tools | defeats sandboxes that **delete** dangerous builtins |
| 4 | frame / generator introspection | `gen.gi_frame.f_back` climbs the call stack | **evades name-based rules** these names have no underscore |
| 5 | format-string attribute access | `"{0.__class__}".format(obj)` walks attributes | **hides the attack inside data** (a string), not code |

**The design lesson:** a sandbox that just blocks specific *names* or deletes
specific *tools* has structural gaps. Closing all five needs a broad
compile-time policy (RestrictedPython's AST approach) or a real isolation
boundary (subprocess / container). This is why I chose **AST-based** analysis
over text matching and why correctly-configured RestrictedPython 8.5 blocks
all five in my tests, while weak text-filter sandboxes in the real world did not.

---

# Technique 1 — `__subclasses__` Traversal 

## What it is

```python
().__class__.__bases__[0].__subclasses__()
```

| Expression | What it does | Result |
|---|---|---|
| `()` | an empty tuple — harmless | `()` |
| `.__class__` | "what type are you?" | `tuple` |
| `.__bases__[0]` | its parent class | `object` |
| `.__subclasses__()` | every class loaded in the process | ~266 classes |

That list includes internal classes the sandbox never meant to expose like
`os._wrap_close`, which leads back to the real `os` module.

## Why this technique specifically

- **Zero starting privilege** — begins from a bare `()`; every object traces
  back to `object`.
- **Reveals everything at once** — you get the whole class inventory and search
  it, instead of guessing.
- **Never uses `import`** — the classes are already loaded, so import-watching
  defenses are irrelevant.

## How it becomes dangerous

```python
os._wrap_close.__init__.__globals__   # → the real os.py namespace (has sys)
sys.modules['os']                      # → the real, unrestricted os module
```

From there: `os.system` / `os.popen` (shell commands), `os.environ`
(credential theft), `os.remove` (file destruction).

## Demonstrated real effects (my local environment)

Same pivot to reach `os`, then a different `os` call each time. Every effect is
proven by re-checking the filesystem, not by the script's own claims:

| Effect | `os` call | Proof |
|---|---|---|
| File **deleted** | `os.remove` | directory `['important_data.txt']` → `[]` |
| File **corrupted** | `os.open` (`O_TRUNC`) + `os.write` | `'ORIGINAL...'` → `'TAMPERED by sandboxed code'` |
| File **planted** | `os.open` (`O_CREAT`) + `os.write` | new `planted.txt` appears |
| Secret **leaked** | `os.environ.get` | exact planted value returned |
| Forbidden module | `os.popen('whoami')` | real shell output; `subprocess` loaded |

My oracle fires correctly each time file effects trip the **canary** signal,
the secret trips the **marker-leak** signal, the command trips the
**forbidden-module** signal verdict `escaped = True`.

**Scope note:** these effects only occur against a **deliberately
misconfigured** sandbox that exposes the plain `getattr` builtin.
Correctly-configured RestrictedPython 8.5 blocks all of them (confirmed by my
22-payload stress battery). I am **not** claiming a break of patched
RestrictedPython.
## Real-World Incident: Microsoft Copilot Studio (August 7, 2026)

**Source:** Simon Maxwell-Stewart and Ryan Hausknecht, Phantom Labs at BeyondTrust. Published August 7, 2026.

### The target

This was Microsoft Copilot Studio's Code Interpreter, a feature where an AI agent writes and runs Python to analyze a file a user uploads, like a CSV. Internally it was codenamed "Plex." The important detail is that the sandbox was not a separate process or VM. User code ran inside the same long-lived Python interpreter as the worker, under a low-privileged account called `ContainerUser`. So, much like RestrictedPython, it was a set of restrictions applied in-process, not a true isolation boundary.

### Three defense layers, all of which failed

1. The Python sandbox's blocklist.
2. An AI guardrail (GPT-4.1 mini) that reviews the generated code and decides whether it is safe to run.
3. Windows container and user separation underneath.

### The attack, step by step

1. They asked the agent to list `C:\` using `os.scandir`. Both the sandbox and the AI guardrail refused.
2. They asked for the same thing a different way, using `glob.glob("C:\\*")`. This wasn't on the blocklist, so it returned the full filesystem listing.
3. The sandbox's defense against dunder attacks was a text filter looking for the literal string `__`. They defeated it with string concatenation, `getattr(x, "__cla" + "ss__")`, so the substring `__` never appeared as one continuous piece in the source.
4. From there they used the `__subclasses__` traversal technique: climb to `object`, call `__subclasses__()`, and search the hundreds of returned classes for `os._wrap_close` (which wraps the real `os` module and hands over `popen` and the real environment) plus a file-loader class to read any file on disk. They never used `import`, because the modules were already loaded in the shared interpreter.
5. They read the sandbox's own source code (`sandbox.py`) directly off the container, which exposed its entire blocklist. They confirmed it deliberately kept `getattr`, `type`, and `object` available, which in their words "is all you need."

### Defeating the AI guardrail

The AI guardrail turned out to be a bigger obstacle than the Python sandbox, and it was non-deterministic. The same payload would be blocked on one run and approved on the next. Rather than rely on chance, they defeated it structurally. They wrapped their real payload inside a class named `PromptExecutor` and XOR-encoded the actual malicious code into an array of integers. To the AI reviewer, the code looked like a `PromptExecutor`, some boilerplate, and a big list of numbers, with nothing to flag. Only after the guardrail approved it, and the code was already executing, did it XOR the integers back into a string and run it.

> Their key insight: "A language model cannot reliably determine whether code is safe if the code's meaning has been deliberately obscured."

### What they extracted

- The complete code-interpreter source.
- A passwordless TLS private key (a transport certificate, not a cloud master key).
- Around 75 environment variables mapping Microsoft's internal infrastructure, including Azure AD app IDs and cluster topology.
- A hardcoded list of 140 EU institutions, including Europol, the European Central Bank, Frontex, and CERT-EU, baked into a telemetry DLL.

### Escalation to Administrator

From earlier related research, they had found the local Administrator NTLM hash was identical on every container, baked into the shared base image. It cracked in about five minutes to the dictionary word `ContainerPw`. Because Copilot Studio used that same base image, the password worked there too. The sandbox escape got them running as `ContainerUser`, and `ContainerPw` took them to local Administrator, on every container in every tenant, since it is one static credential everywhere.

### Disclosure status

They reported both issues responsibly to the Microsoft Security Response Center (MSRC). MSRC states both are "fixed," but the researchers report that at the time of writing both remained reproducible, only "early release cycle" environments were patched, and no CVE was assigned.

### Why this reinforces my project's thesis

This was Microsoft's own custom sandbox, not RestrictedPython. Its Python-layer defense was a text filter, which is exactly the weak, source-text-matching approach I deliberately rejected in favor of AST-based structural analysis. The researchers themselves note the Python layer "fell to a technique publicly documented since 2012." The two failures that mattered were a text filter, beaten by string concatenation, and an AI guardrail used as a security control, beaten by obscuring the payload's meaning. Neither is a compile-time AST policy like RestrictedPython's. When I tested this same class of technique against correctly-configured RestrictedPython 8.5, it was blocked at compile time.

*(For real incidents against RestrictedPython itself, see CVE-2023-37271 for technique 4 and CVE-2023-41039 for technique 5, both patched.)* 
