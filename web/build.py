"""Build the self-contained demo page from the real package source.

Reads the static-analysis modules (no dynamic/corpus code) and embeds them in
web/index.html, which runs StaticAnalyzer in the browser via Pyodide. Static only:
the page parses and pattern-matches code, it never executes it.

    python web/build.py
"""

from __future__ import annotations

import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "sandbox_escape_finder", "src", "sandbox_escape_finder")

# The closed set of modules StaticAnalyzer needs (verified: pure stdlib).
MODULES = {
    "sandbox_escape_finder/__init__.py": "",          # minimal: skip the real one
    "sandbox_escape_finder/config.py": None,
    "sandbox_escape_finder/constfold.py": None,
    "sandbox_escape_finder/verify.py": None,
    "sandbox_escape_finder/severity.py": None,
    "sandbox_escape_finder/static/__init__.py": "",
    "sandbox_escape_finder/static/base.py": None,
    "sandbox_escape_finder/static/detectors.py": None,
    "sandbox_escape_finder/static/analyzer.py": None,
}

EXAMPLES = [
    ("Classic escape", "().__class__.__bases__[0].__subclasses__()"),
    ("Obfuscated name (concat)", "getattr((), '__sub' + 'classes__')"),
    ("Obfuscated name (chr)", "getattr((), chr(95)+chr(95)+'class'+chr(95)+chr(95))"),
    ("Name built via join(map(chr))",
     "getattr((), ''.join(map(chr, [95,95,99,108,97,115,115,95,95])))"),
    ("getattr aliased", "(lambda f: f(0, '__class__'))(getattr)"),
    ("Bound to a variable", "n = '__globals__'\ngetattr((lambda: 0), n)"),
    ("Dangerous builtin", "__import__('os')"),
    ("Benign (not flagged)", "getattr(config, 'timeout')\nopen('data.txt').read()"),
]


def _read(rel: str) -> str:
    with open(os.path.join(SRC, rel.split("sandbox_escape_finder/", 1)[1])) as f:
        return f.read()


def main() -> None:
    files = {path: (content if content is not None else _read(path))
             for path, content in MODULES.items()}
    files_js = json.dumps(files)
    examples_js = json.dumps(EXAMPLES)
    html = _TEMPLATE.replace("/*FILES*/", files_js).replace("/*EXAMPLES*/", examples_js)
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html")
    with open(out, "w") as f:
        f.write(html)
    print(f"wrote {out} ({len(html)} bytes, {len(files)} modules embedded)")


_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sandbox Escape Finder — live demo</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0;
         background: #0d1117; color: #e6edf3; line-height: 1.5; }
  .wrap { max-width: 860px; margin: 0 auto; padding: 28px 18px 60px; }
  h1 { font-size: 22px; margin: 0 0 4px; }
  .sub { color: #8b949e; font-size: 14px; margin: 0 0 20px; }
  .note { background: #161b22; border: 1px solid #30363d; border-radius: 8px;
          padding: 10px 14px; font-size: 13px; color: #8b949e; margin-bottom: 18px; }
  textarea { width: 100%; height: 150px; background: #161b22; color: #e6edf3;
             border: 1px solid #30363d; border-radius: 8px; padding: 12px;
             font-family: ui-monospace, Menlo, monospace; font-size: 14px; resize: vertical; }
  .row { display: flex; gap: 10px; align-items: center; margin: 12px 0; flex-wrap: wrap; }
  button { background: #238636; color: #fff; border: 0; border-radius: 6px;
           padding: 9px 16px; font-size: 14px; font-weight: 500; cursor: pointer; }
  button:disabled { background: #30363d; color: #8b949e; cursor: default; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 14px; }
  .chip { background: #161b22; border: 1px solid #30363d; color: #c9d1d9;
          border-radius: 999px; padding: 5px 11px; font-size: 12px; cursor: pointer; }
  .chip:hover { border-color: #58a6ff; }
  #out { margin-top: 16px; }
  .finding { border-left: 3px solid #30363d; background: #161b22; border-radius: 6px;
             padding: 9px 12px; margin-bottom: 8px; font-size: 14px; }
  .finding.high { border-left-color: #f85149; }
  .finding.medium { border-left-color: #d29922; }
  .finding.low { border-left-color: #58a6ff; }
  .sev { font-family: ui-monospace, monospace; font-size: 11px; font-weight: 700;
         padding: 1px 6px; border-radius: 4px; margin-right: 8px; }
  .sev.high { background: #f8514933; color: #ff7b72; }
  .sev.medium { background: #d2992233; color: #e3b341; }
  .sev.low { background: #58a6ff33; color: #79c0ff; }
  .tech { font-family: ui-monospace, monospace; font-size: 13px; }
  .hint { color: #8b949e; font-size: 13px; }
  .clean { color: #3fb950; font-weight: 500; }
  code { font-family: ui-monospace, monospace; background:#161b22; padding:1px 5px; border-radius:4px; }
  a { color: #58a6ff; }
  .foot { margin-top: 30px; color: #8b949e; font-size: 13px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Sandbox Escape Finder</h1>
  <p class="sub">Paste Python and see which sandbox-escape patterns the static analyzer flags.</p>
  <div class="note">This runs the project's real static detectors in your browser (via Pyodide).
    It only <b>parses and pattern-matches</b> — your code is never executed, and nothing leaves your browser.</div>

  <div class="chips" id="examples"></div>
  <textarea id="code" spellcheck="false">().__class__.__bases__[0].__subclasses__()</textarea>
  <div class="row">
    <button id="scan" disabled>Loading analyzer…</button>
    <span class="hint" id="status">fetching Python runtime…</span>
  </div>
  <div id="out"></div>

  <p class="foot">build 3 · Part of <a href="https://github.com/Nisha1321/sandbox-escape-finder" target="_blank" rel="noopener">github.com/Nisha1321/sandbox-escape-finder</a>.
    The dynamic escape-execution side of the project is intentionally not included here.</p>
</div>

<script src="https://cdn.jsdelivr.net/pyodide/v0.26.2/full/pyodide.js"></script>
<script>
const FILES = /*FILES*/;
const EXAMPLES = /*EXAMPLES*/;
let pyReady = null;

function setStatus(t){ document.getElementById('status').textContent = t; }

const PYODIDE_URL = "https://cdn.jsdelivr.net/pyodide/v0.26.2/full/";
async function boot() {
  window.__sef_stage = 'loadPyodide';
  setStatus('loading Python runtime…');
  const pyodide = await loadPyodide({ indexURL: PYODIDE_URL });
  window.__sef_stage = 'writeFiles';
  setStatus('loading analyzer modules…');
  // write the package into Pyodide's virtual filesystem.
  // per-segment mkdir with try/catch so re-creating an existing dir never throws.
  const mkdirp = (dir) => {
    let cur = '';
    for (const p of dir.split('/')) {
      if (!p) continue;
      cur = cur ? cur + '/' + p : p;
      try { pyodide.FS.mkdir(cur); } catch (e) { /* already exists */ }
    }
  };
  for (const [path, content] of Object.entries(FILES)) {
    const dir = path.substring(0, path.lastIndexOf('/'));
    if (dir) mkdirp(dir);
    pyodide.FS.writeFile(path, content);
  }
  window.__sef_stage = 'import';
  pyodide.runPython(`
import sys
sys.path.insert(0, '')
from sandbox_escape_finder.static.analyzer import StaticAnalyzer
_analyzer = StaticAnalyzer()
import json as _json
def _scan(src):
    try:
        return _json.dumps({"ok": True, "findings": _analyzer.scan(src)})
    except SyntaxError as e:
        return _json.dumps({"ok": False, "error": "SyntaxError: " + str(e)})
`);
  return pyodide;
}

function render(res) {
  const out = document.getElementById('out');
  if (!res.ok) { out.innerHTML = '<div class="finding"><span class="hint">'+res.error+'</span></div>'; return; }
  const f = res.findings;
  if (!f.length) { out.innerHTML = '<div class="clean">✓ No escape patterns flagged.</div>'; return; }
  const order = {high:0, medium:1, low:2};
  f.sort((a,b)=> (order[a.severity]??3)-(order[b.severity]??3));
  out.innerHTML = f.map(x => {
    const sev = x.severity || 'low';
    return '<div class="finding '+sev+'">'
      + '<span class="sev '+sev+'">'+sev.toUpperCase()+'</span>'
      + '<span class="tech">'+x.technique+'</span>'
      + ' <span class="hint">· line '+x.lineno+' · conf '+x.confidence+'</span>'
      + '<div class="hint">'+(x.snippet_hint||'')+'</div></div>';
  }).join('');
}

async function scan() {
  const py = await pyReady;
  const src = document.getElementById('code').value;
  const res = JSON.parse(py.runPython('_scan(' + JSON.stringify(src) + ')'));
  render(res);
}

function initExamples() {
  const box = document.getElementById('examples');
  EXAMPLES.forEach(([label, code]) => {
    const c = document.createElement('span');
    c.className = 'chip'; c.textContent = label;
    c.onclick = () => { document.getElementById('code').value = code; scan(); };
    box.appendChild(c);
  });
}

initExamples();
pyReady = boot().then(py => {
  const b = document.getElementById('scan');
  b.disabled = false; b.textContent = 'Scan';
  b.onclick = scan;
  setStatus('ready — the analyzer runs locally in your browser.');
  scan();
  return py;
}).catch(e => {
  console.error('BOOT FAIL', e);
  let d;
  try { d = (e && e.message) || (e && e.toString && e.toString()) || JSON.stringify(e) || ('type:'+typeof e); }
  catch (_) { d = 'unprintable error'; }
  setStatus('failed at ' + (window.__sef_stage||'?') + ': ' + String(d).slice(0,280));
});
</script>
</body>
</html>
"""


if __name__ == "__main__":
    main()
