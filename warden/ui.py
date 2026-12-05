"""Warden lightweight web UI — zero dependencies (Python stdlib only).

Run::

    python -m warden.ui                 # then open http://127.0.0.1:8765
    python -m warden.ui --port 9000

The UI lets a reviewer pick a fixture (or paste a request), choose the
deterministic ``--offline`` path or the model-backed OpenMinion path, and see the
verdict, evidence, and the live SDK quirk log. Nothing is written to disk except
an optional temp request file for the agent path.
"""

from __future__ import annotations

import argparse
import json
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .checks import run_checks
from .quirks import QuirkLog

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_DEFAULT_POLICY = _ROOT / "policy" / "policy.json"
_DEFAULT_RULES = _ROOT / "policy" / "rules.json"
_EXAMPLES = _ROOT / "examples"

# Set by main() so the handler can resolve defaults.
_CONFIG: dict = {"config": None, "agent_id": None, "policy": str(_DEFAULT_POLICY), "rules": str(_DEFAULT_RULES)}


def _list_fixtures() -> dict:
    fixtures = {}
    for path in sorted(_EXAMPLES.glob("*.json")):
        fixtures[path.stem] = path.read_text(encoding="utf-8")
    return fixtures


def _handle_review(payload: dict) -> dict:
    quirklog = QuirkLog()
    request_text = payload.get("request_text", "")
    mode = payload.get("mode", "offline")
    policy = payload.get("policy") or _CONFIG["policy"]
    rules = payload.get("rules") or _CONFIG["rules"]
    spent_today = float(payload.get("spent_today", 0.0) or 0.0)
    spent_lifetime = float(payload.get("spent_lifetime", 0.0) or 0.0)

    try:
        request = json.loads(request_text)
    except Exception as exc:  # noqa: BLE001
        return {"error": f"request is not valid JSON: {exc}", "quirks": quirklog.to_dict()}

    if mode == "offline":
        quirklog.record("offline", "deterministic mode via web UI (zero-secret)")
        verdict = run_checks(
            request,
            policy_path=policy,
            rules_path=rules,
            spent_today=spent_today,
            spent_lifetime=spent_lifetime,
        )
        verdict["_run"] = {"mode": "offline"}
        return {"verdict": verdict, "quirks": quirklog.to_dict()}

    # model-backed path
    from .agent import review

    quirklog.record("online", "invoking OpenMinion verdict agent via web UI", mode=mode)
    tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8")
    try:
        json.dump(request, tmp)
        tmp.close()
        session_id = f"warden-ui-{abs(hash(request_text)) % 10**8}"
        verdict = review(
            tmp.name,
            policy_path=policy,
            rules_path=rules,
            config_path=payload.get("config") or _CONFIG["config"],
            agent_id=payload.get("agent_id") or _CONFIG["agent_id"],
            session_id=session_id,
            quirklog=quirklog,
            spent_today=spent_today,
            spent_lifetime=spent_lifetime,
        )
        return {"verdict": verdict, "quirks": quirklog.to_dict()}
    except Exception as exc:  # noqa: BLE001
        quirklog.record("provider_error", "agent run failed", error=str(exc), type=type(exc).__name__)
        return {"error": f"{type(exc).__name__}: {exc}", "quirks": quirklog.to_dict()}
    finally:
        try:
            Path(tmp.name).unlink(missing_ok=True)
        except OSError:
            pass


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: str, ctype: str = "application/json") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/", "/index.html"):
            self._send(200, HTML, "text/html; charset=utf-8")
        elif self.path == "/api/fixtures":
            self._send(200, json.dumps(_list_fixtures()))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/api/review":
            self._send(404, json.dumps({"error": "not found"}))
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw or b"{}")
        except Exception as exc:  # noqa: BLE001
            self._send(400, json.dumps({"error": f"bad json: {exc}"}))
            return
        self._send(200, json.dumps(_handle_review(payload)))

    def log_message(self, *_args) -> None:  # silence default logging
        return


HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Warden — Guard Agent</title>
<style>
  :root { --bg:#0f1117; --panel:#171a23; --fg:#e6e6e6; --muted:#8b93a7;
          --allow:#2ecc71; --deny:#e74c3c; --escalate:#f1c40f; --accent:#4c8bf5; }
  * { box-sizing: border-box; }
  body { margin:0; font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;
         background:var(--bg); color:var(--fg); }
  header { padding:14px 18px; border-bottom:1px solid #262b36; display:flex;
           align-items:center; gap:12px; }
  header h1 { font-size:16px; margin:0; letter-spacing:.5px; }
  header .tag { color:var(--muted); font-size:12px; }
  main { display:grid; grid-template-columns: 1fr 1fr; gap:14px; padding:14px; }
  .panel { background:var(--panel); border:1px solid #262b36; border-radius:8px; padding:12px; }
  .panel h2 { font-size:12px; text-transform:uppercase; color:var(--muted); margin:0 0 10px; }
  textarea { width:100%; min-height:220px; background:#0d0f15; color:var(--fg);
             border:1px solid #262b36; border-radius:6px; padding:10px; font:13px/1.5 inherit; resize:vertical; }
  .fixtures { display:flex; flex-wrap:wrap; gap:6px; margin-bottom:10px; }
  button { background:#222633; color:var(--fg); border:1px solid #2c3240; border-radius:6px;
           padding:6px 10px; cursor:pointer; font:12px inherit; }
  button:hover { border-color:var(--accent); }
  button.primary { background:var(--accent); border-color:var(--accent); color:#fff; }
  .row { display:flex; align-items:center; gap:14px; margin:10px 0; flex-wrap:wrap; }
  .row label { color:var(--muted); font-size:12px; display:flex; align-items:center; gap:6px; }
  .badge { display:inline-block; padding:4px 12px; border-radius:999px; font-weight:700; letter-spacing:.5px; }
  .badge.ALLOW { background:rgba(46,204,113,.15); color:var(--allow); }
  .badge.DENY { background:rgba(231,76,60,.15); color:var(--deny); }
  .badge.ESCALATE { background:rgba(241,196,15,.15); color:var(--escalate); }
  .risk { font-size:28px; font-weight:700; }
  pre { background:#0d0f15; border:1px solid #262b36; border-radius:6px; padding:10px;
        overflow:auto; max-height:360px; font-size:12px; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid #262b36; vertical-align:top; }
  th { color:var(--muted); font-weight:600; }
  .muted { color:var(--muted); }
  .sev-ERROR { color:var(--deny); } .sev-WARN { color:var(--escalate); }
  @media (max-width: 820px) { main { grid-template-columns: 1fr; } }
</style>
</head>
<body>
<header>
  <h1>Warden</h1>
  <span class="tag">deterministic checks · reasoned verdicts · OpenMinion 0.1</span>
</header>
<main>
  <section class="panel">
    <h2>Request</h2>
    <div class="fixtures" id="fixtures"></div>
    <textarea id="req" spellcheck="false"></textarea>
    <div class="row">
      <label><input type="radio" name="mode" value="offline" checked /> offline (zero-secret)</label>
      <label><input type="radio" name="mode" value="model" /> model (OpenMinion)</label>
    </div>
    <div class="row">
      <button class="primary" id="run">Run guard</button>
      <span class="muted" id="status"></span>
    </div>
  </section>
  <section class="panel">
    <h2>Verdict</h2>
    <div id="verdict" class="muted">Run the guard to see a verdict.</div>
    <h2 style="margin-top:14px">Quirk log</h2>
    <pre id="quirks" class="muted">—</pre>
  </section>
</main>
<script>
const $ = (id) => document.getElementById(id);
let fixtures = {};

async function loadFixtures() {
  fixtures = await (await fetch('/api/fixtures')).json();
  const box = $('fixtures');
  box.innerHTML = '';
  Object.keys(fixtures).forEach((name) => {
    const b = document.createElement('button');
    b.textContent = name;
    b.onclick = () => { $('req').value = fixtures[name]; $('status').textContent = ''; };
    box.appendChild(b);
  });
  const first = Object.keys(fixtures)[0];
  if (first) $('req').value = fixtures[first];
}

function esc(s) { return String(s).replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c])); }

function renderVerdict(v) {
  if (!v) { $('verdict').innerHTML = '<span class="muted">—</span>'; return; }
  const cls = (v.decision || '').toUpperCase();
  const ev = v.evidence || [];
  const rows = ev.map(e => `<tr><td>${esc(e.check)}</td>
    <td class="sev-${esc(e.severity)}">${esc(e.severity)}</td>
    <td>${esc(e.message)}</td><td class="muted">${esc(e.detail||'')}</td></tr>`).join('');
  $('verdict').innerHTML = `
    <div class="row">
      <span class="badge ${cls}">${esc(v.decision||'?')}</span>
      <span class="risk">${v.risk_score ?? '?'}</span><span class="muted">risk</span>
    </div>
    <p>${esc(v.reason||'')}</p>
    ${rows ? `<table><thead><tr><th>check</th><th>severity</th><th>message</th><th>detail</th></tr></thead>
      <tbody>${rows}</tbody></table>` : '<p class="muted">No findings.</p>'}
    <p class="muted">baseline: ${v.baseline === false ? 'false (model)' : 'true (deterministic)'}</p>`;
}

$('run').onclick = async () => {
  const mode = document.querySelector('input[name=mode]:checked').value;
  $('status').textContent = 'running…';
  try {
    const res = await fetch('/api/review', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ request_text: $('req').value, mode })
    });
    const data = await res.json();
    if (data.error) { $('status').textContent = data.error; renderVerdict(null); }
    else { $('status').textContent = ''; renderVerdict(data.verdict); }
    $('quirks').textContent = JSON.stringify(data.quirks, null, 2);
    $('quirks').classList.remove('muted');
  } catch (e) {
    $('status').textContent = 'request failed: ' + e;
  }
};

loadFixtures();
</script>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden lightweight web UI")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--config", default=None, help="OpenMinion config path (model mode)")
    parser.add_argument("--agent-id", default=None, help="OpenMinion agent id (model mode)")
    parser.add_argument("--policy", default=str(_DEFAULT_POLICY))
    parser.add_argument("--rules", default=str(_DEFAULT_RULES))
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)

    _CONFIG.update(config=args.config, agent_id=args.agent_id, policy=args.policy, rules=args.rules)

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://{args.host}:{args.port}"
    print(f"Warden UI → {url}   (Ctrl+C to stop)")
    if not args.no_browser:
        try:
            import webbrowser

            webbrowser.open(url)
        except Exception:  # noqa: BLE001
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping…")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())