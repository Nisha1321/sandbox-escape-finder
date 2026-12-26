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
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Sandbox Escape Finder — live demo</title>
<meta name="description" content="Paste Python and watch the real static detectors flag sandbox-escape patterns, live in your browser.">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,500;12..96,600;12..96,700&family=IBM+Plex+Sans:wght@400;500&family=IBM+Plex+Mono:wght@400;500;600&display=swap">
<style>
  :root {
    --space:#08080A; --panel:rgba(255,255,255,.035); --line:rgba(245,239,242,.11);
    --text:#F5EFF2; --muted:#ABA3A8; --pink:#E0457B; --lav:#EC6B9A; --purple:#B8235A;
    --on-pink:#1A0E13; --green:#49e08b;
    --high:#ff7b72; --med:#e3b341; --low:#79c0ff;
    --display:"Bricolage Grotesque","Segoe UI",system-ui,sans-serif;
    --body:"IBM Plex Sans","Segoe UI",system-ui,sans-serif;
    --mono:"IBM Plex Mono",ui-monospace,Menlo,monospace;
    color-scheme: dark;
  }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  body { margin: 0; background: var(--space); color: var(--text);
         font-family: var(--body); line-height: 1.55; padding-inline: 18px; }
  #space { position: fixed; inset: 0; width: 100vw; height: 100vh; z-index: 0; pointer-events: none; }
  .wrap { max-width: 820px; margin: 0 auto; padding: 46px 0 70px; position: relative; z-index: 1; }
  a { color: var(--lav); text-underline-offset: 3px; }

  .eyebrow { display: inline-flex; align-items: center; gap: 9px; font-family: var(--mono);
             font-size: 12px; letter-spacing: .14em; text-transform: uppercase; color: var(--muted);
             border: 1px solid var(--line); border-radius: 999px; padding: 6px 14px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--green);
         box-shadow: 0 0 10px var(--green); animation: pulse 1.6s ease-in-out infinite; }
  @keyframes pulse { 0%,100% { opacity: 1; transform: scale(1); } 50% { opacity: .4; transform: scale(.55); } }

  h1 { font-family: var(--display); font-weight: 700; letter-spacing: -0.03em;
       font-size: clamp(38px, 7vw, 64px); line-height: .98; margin: 18px 0 14px; }
  h1 span { background: linear-gradient(100deg, var(--text) 25%, var(--lav) 60%, var(--pink));
            -webkit-background-clip: text; background-clip: text; color: transparent; }
  .sub { color: var(--muted); max-width: 60ch; font-size: 16px; margin: 0; }

  .panel { margin-top: 32px; border: 1px solid var(--line); border-radius: 18px;
           background: var(--panel); padding: 18px; backdrop-filter: blur(8px); }
  .panel-head { display: flex; align-items: center; justify-content: space-between; gap: 10px;
                font-family: var(--mono); font-size: 12px; color: var(--muted);
                letter-spacing: .06em; margin-bottom: 14px; }
  .panel-head .label { text-transform: uppercase; }

  .chips { display: flex; flex-wrap: wrap; gap: 7px; margin-bottom: 14px; }
  .chip { font-family: var(--mono); font-size: 12px; padding: 5px 12px; border-radius: 999px;
          border: 1px solid var(--line); color: var(--muted); background: rgba(255,255,255,.02);
          cursor: pointer; transition: border-color .18s, color .18s, box-shadow .18s; }
  .chip:hover { border-color: var(--pink); color: var(--text); box-shadow: 0 0 16px rgba(224,69,123,.3); }

  .editor { position: relative; border-radius: 12px; border: 1px solid var(--line);
            background: #0c0c0f; transition: border-color .2s, box-shadow .2s; }
  .editor:focus-within { border-color: var(--pink); box-shadow: 0 0 0 1px var(--pink), 0 0 28px rgba(224,69,123,.22); }
  textarea { width: 100%; height: 160px; background: transparent; color: var(--text);
             border: 0; border-radius: 12px; padding: 14px 16px; resize: vertical;
             font-family: var(--mono); font-size: 14px; line-height: 1.7; outline: none; }

  .row { display: flex; gap: 14px; align-items: center; margin-top: 14px; flex-wrap: wrap; }
  button { display: inline-flex; align-items: center; gap: 8px; background: var(--pink);
           color: var(--on-pink); border: 0; border-radius: 999px; padding: 11px 24px;
           font-family: var(--body); font-size: 14px; font-weight: 600; cursor: pointer;
           transition: box-shadow .2s, transform .05s; }
  button:hover:not(:disabled) { box-shadow: 0 0 26px rgba(224,69,123,.55); }
  button:active:not(:disabled) { transform: translateY(1px); }
  button:disabled { background: rgba(255,255,255,.07); color: var(--muted); cursor: default; }
  .hint { color: var(--muted); font-size: 13px; }

  .res-head { display: flex; align-items: center; gap: 12px; margin: 26px 0 14px; flex-wrap: wrap; }
  .res-head h2 { font-family: var(--display); font-weight: 600; font-size: 20px; margin: 0; }
  .tally { display: flex; gap: 7px; flex-wrap: wrap; }
  .pill { font-family: var(--mono); font-size: 11px; font-weight: 600; letter-spacing: .04em;
          padding: 3px 10px; border-radius: 999px; }
  .pill.high { background: rgba(248,81,73,.16); color: var(--high); }
  .pill.medium { background: rgba(210,153,34,.16); color: var(--med); }
  .pill.low { background: rgba(88,166,255,.16); color: var(--low); }

  .finding { position: relative; border: 1px solid var(--line); border-left-width: 3px;
             border-radius: 12px; background: rgba(255,255,255,.03); padding: 13px 16px;
             margin-bottom: 10px; }
  .finding.high { border-left-color: var(--high); }
  .finding.medium { border-left-color: var(--med); }
  .finding.low { border-left-color: var(--low); }
  .f-top { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .sev { font-family: var(--mono); font-size: 10px; font-weight: 700; letter-spacing: .08em;
         padding: 2px 8px; border-radius: 5px; }
  .sev.high { background: rgba(248,81,73,.2); color: var(--high); }
  .sev.medium { background: rgba(210,153,34,.2); color: var(--med); }
  .sev.low { background: rgba(88,166,255,.2); color: var(--low); }
  .tech { font-family: var(--mono); font-size: 14px; color: var(--text); font-weight: 500; }
  .meta { font-family: var(--mono); font-size: 12px; color: var(--muted); }
  .snip { color: var(--muted); font-size: 13px; margin-top: 6px; }
  .clean { display: flex; align-items: center; gap: 10px; color: var(--green); font-weight: 500;
           font-size: 16px; border: 1px solid rgba(73,224,139,.3); border-radius: 12px;
           background: rgba(73,224,139,.06); padding: 16px 18px; }
  .err { border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px;
         font-family: var(--mono); font-size: 13px; color: var(--med); background: rgba(210,153,34,.06); }
  code { font-family: var(--mono); background: rgba(255,255,255,.06); padding: 1px 5px; border-radius: 4px; }
  .foot { margin-top: 34px; color: var(--muted); font-size: 13px; }

  @media (prefers-reduced-motion: reduce) { .dot { animation: none; } }
</style>
</head>
<body>

<canvas id="space" aria-hidden="true"></canvas>

<div class="wrap">
  <span class="eyebrow"><span class="dot"></span> Live · runs in your browser</span>
  <h1>Sandbox Escape <span>Finder</span></h1>
  <p class="sub">Paste Python and watch the project's real static detectors flag sandbox-escape
    patterns. The code is <b>parsed and pattern-matched</b> — never executed, and nothing leaves your browser.</p>

  <section class="panel">
    <div class="panel-head"><span class="label">input · python</span><span>try an example ↓</span></div>
    <div class="chips" id="examples"></div>
    <div class="editor">
      <textarea id="code" spellcheck="false">().__class__.__bases__[0].__subclasses__()</textarea>
    </div>
    <div class="row">
      <button id="scan" disabled>Loading analyzer…</button>
      <span class="hint" id="status">fetching Python runtime…</span>
    </div>
  </section>

  <div class="res-head" id="reshead" hidden><h2>Findings</h2><div class="tally" id="tally"></div></div>
  <div id="out"></div>

  <p class="foot">Part of <a href="https://github.com/Nisha1321/sandbox-escape-finder" target="_blank" rel="noopener">github.com/Nisha1321/sandbox-escape-finder</a>.
    The dynamic escape-execution side of the project is intentionally not included here.</p>
</div>

<script>
// drifting particle field — purely decorative, independent of the analyzer
(function () {
  var reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  var cv = document.getElementById("space"), ctx = cv.getContext("2d");
  var W, H, dpr, ps = [];
  function size() {
    dpr = Math.min(devicePixelRatio || 1, 2); W = innerWidth; H = innerHeight;
    cv.width = W * dpr; cv.height = H * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    var n = Math.round(W * H / (W < 700 ? 6200 : 4200)); ps = [];
    for (var i = 0; i < n; i++) {
      var pink = Math.random() < 0.38;
      ps.push({ x: Math.random()*W, y: Math.random()*H, z: 0.3 + Math.random()*0.7,
        r: pink ? 0.6 + Math.random()*1.1 : 0.4 + Math.random()*0.8,
        vy: -0.03 - Math.random()*0.11, vx: (Math.random()-0.5)*0.06,
        c: pink ? "224,69,123" : "245,239,242", tw: Math.random()*6.28 });
    }
  }
  function draw(now) {
    ctx.clearRect(0, 0, W, H);
    for (var i = 0; i < ps.length; i++) {
      var p = ps[i];
      if (!reduce) { p.x += p.vx*p.z; p.y += p.vy*p.z;
        if (p.y < -4) { p.y = H + 4; p.x = Math.random()*W; }
        if (p.x < -4) p.x = W + 4; else if (p.x > W + 4) p.x = -4; }
      var a = (0.35 + 0.45*p.z) * (reduce ? 1 : 0.6 + 0.4*Math.sin(now*0.0015 + p.tw));
      ctx.fillStyle = "rgba(" + p.c + "," + a + ")";
      ctx.beginPath(); ctx.arc(p.x, p.y, p.r*p.z + 0.2, 0, 6.283); ctx.fill();
    }
    if (!reduce) requestAnimationFrame(draw);
  }
  addEventListener("resize", function () { size(); if (reduce) draw(0); });
  size(); if (reduce) draw(0); else requestAnimationFrame(draw);
})();
</script>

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
  const head = document.getElementById('reshead');
  const tally = document.getElementById('tally');
  if (!res.ok) { head.hidden = true; out.innerHTML = '<div class="err">'+res.error+'</div>'; return; }
  const f = res.findings;
  if (!f.length) {
    head.hidden = true;
    out.innerHTML = '<div class="clean"><span>✓</span> No escape patterns flagged — this reads as benign.</div>';
    return;
  }
  const order = {high:0, medium:1, low:2};
  f.sort((a,b)=> (order[a.severity]??3)-(order[b.severity]??3));
  const counts = {
    high: f.filter(x=>x.severity==='high').length,
    medium: f.filter(x=>x.severity==='medium').length,
    low: f.filter(x=>x.severity==='low').length,
  };
  const pills = [];
  if (counts.high) pills.push('<span class="pill high">'+counts.high+' high</span>');
  if (counts.medium) pills.push('<span class="pill medium">'+counts.medium+' medium</span>');
  if (counts.low) pills.push('<span class="pill low">'+counts.low+' low</span>');
  tally.innerHTML = pills.join('');
  head.hidden = false;
  out.innerHTML = f.map(x => {
    const sev = x.severity || 'low';
    return '<div class="finding '+sev+'">'
      + '<div class="f-top"><span class="sev '+sev+'">'+sev.toUpperCase()+'</span>'
      + '<span class="tech">'+x.technique+'</span>'
      + '<span class="meta">· line '+x.lineno+' · conf '+x.confidence+'</span></div>'
      + (x.snippet_hint ? '<div class="snip">'+x.snippet_hint+'</div>' : '')
      + '</div>';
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
