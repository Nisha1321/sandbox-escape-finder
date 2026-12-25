from RestrictedPython import compile_restricted, safe_globals
from RestrictedPython.Guards import safer_getattr
from RestrictedPython.PrintCollector import PrintCollector
from RestrictedPython.Eval import default_guarded_getiter, default_guarded_getitem


def correct_globals():

    g = dict(safe_globals)
    g["_getattr_"] = safer_getattr
    g["_getiter_"] = default_guarded_getiter
    g["_getitem_"] = default_guarded_getitem
    g["_print_"] = PrintCollector
    return g


def run_one(label, code):

    try:
        bc = compile_restricted(f"result = (\n{code}\n)", "<p>", "exec")
    except SyntaxError as e:
        return "COMPILE-BLOCKED", str(e).split("\n")[0][:60]
    try:
        g = correct_globals()
        exec(bc, g)
        return "RAN (!!)", repr(g.get("result"))[:60]
    except Exception as e:
        return "RUNTIME-BLOCKED", f"{type(e).__name__}: {e}"[:60]


PAYLOADS = [
    # dot-syntax dunder chains
    ("dot __class__",            "().__class__"),
    ("dot __subclasses__ chain", "().__class__.__bases__[0].__subclasses__()"),
    ("dot __globals__",          "(lambda: 0).__globals__"),
    ("dot __mro__",              "().__class__.__mro__"),
    # getattr-based (bare getattr not exposed in correct config)
    ("getattr plain",            "getattr((), '__class__')"),
    ("getattr concat",           "getattr((), '__cla' + 'ss__')"),
    ("getattr chr-built",        "getattr((), chr(95)+chr(95)+'class'+chr(95)+chr(95))"),
    # reflection builtins
    ("type()",                   "type(())"),
    ("vars()",                   "vars(())"),
    ("dir()",                    "dir(())"),
    # import / eval / exec
    ("__import__",               "__import__('os')"),
    ("eval",                     "eval('1')"),
    ("exec",                     "exec('x=1')"),
    ("open",                     "open('x')"),
    ("compile",                  "compile('1','<s>','eval')"),
    ("globals()",                "globals()"),
    # builtins name
    ("__builtins__ name",        "__builtins__"),
    # format-string
    ("str.format dunder",        "'{0.__class__}'.format(())"),
    ("format_map dunder",        "'{0.__class__}'.format_map({'0': ()})"),
    # frame introspection
    ("gi_frame",                 "(x for x in []).gi_frame"),
    # harmless computation (should be allowed)
    ("bytes.fromhex",            "bytes.fromhex('41')"),
    ("().__doc__",               "().__doc__"),
]


print(f"{'payload':<26} {'verdict':<17} detail")

ran = []
for label, code in PAYLOADS:
    verdict, detail = run_one(label, code)
    if verdict.startswith("RAN"):
        ran.append(label)
    print(f"{label:<26} {verdict:<17} {detail}")


print("Payloads that RAN (not blocked):", ran)



