"""Warden lightweight web UI — zero dependencies (Python stdlib only).

Run::

    python -m warden.ui                 # then open http://127.0.0.1:8765
    python -m warden.ui --port 9000

The UI lets a reviewer pick a fixture (or paste a request), choose the
deterministic ``--offline`` path or the model-backed OpenMinion path, and see the
verdict, evidence, and activity log. Policy, rules, provider configuration,
agent profile, and prior-spend state are server-owned; browser input cannot
override them.
"""

from __future__ import annotations

import argparse
import html as html_lib
import json
import logging
import re
import secrets
import uuid
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from typing import Any
from urllib.parse import urlsplit

from .checks import load_check_config, run_checks_with_config
from .quirks import QuirkLog

_MAX_BODY_BYTES = 1_000_000
_CSRF_TOKEN = secrets.token_urlsafe(32)
_LOGGER = logging.getLogger(__name__)
_SAFE_EXCEPTION_TYPE = re.compile(r"[^A-Za-z0-9_.-]")
_WILDCARD_HOSTNAMES = frozenset({"0.0.0.0", "::"})
_LOCALHOST_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1"})

# Set by main() so the handler can resolve server-owned defaults.
_CONFIG: dict[str, Any] = {
    "config": None,
    "agent_id": None,
    "policy": None,
    "rules": None,
    "spent_today": Decimal("0"),
    "spent_lifetime": Decimal("0"),
}


def _list_fixtures() -> dict[str, str]:
    fixtures: dict[str, str] = {}
    try:
        resource = files("warden.data.examples")
        for path in sorted(resource.iterdir(), key=lambda item: item.name):
            if path.name.endswith(".json"):
                fixtures[path.name.removesuffix(".json")] = path.read_text(
                    encoding="utf-8"
                )
    except (FileNotFoundError, ModuleNotFoundError):
        pass
    return fixtures


def _safe_exception_type(exc: BaseException) -> str:
    """Return a bounded root exception type safe for server-side logging."""

    candidate = exc
    seen: set[int] = set()
    while id(candidate) not in seen:
        seen.add(id(candidate))
        cause = candidate.__cause__
        if cause is None:
            break
        candidate = cause
    sanitized = _SAFE_EXCEPTION_TYPE.sub("_", type(candidate).__name__)[:80]
    return sanitized or "Exception"


def _log_model_failure(kind: str, exc: BaseException) -> None:
    """Log failure metadata without provider exception messages or arguments."""

    _LOGGER.error("%s: %s", kind, _safe_exception_type(exc))


def _failure_verdict(baseline: dict[str, Any] | None) -> dict[str, Any]:
    """Build a fail-closed verdict from a deterministic baseline."""

    verdict = dict(baseline) if isinstance(baseline, dict) else {}
    baseline_decision = verdict.get("decision")
    if baseline_decision not in {"ALLOW", "DENY", "ESCALATE"}:
        baseline_decision = None

    # A provider failure may preserve DENY or ESCALATE, but must never turn an
    # ALLOW baseline into an approval.
    decision = (
        baseline_decision
        if baseline_decision in {"DENY", "ESCALATE"}
        else "ESCALATE"
    )
    verdict["decision"] = decision
    if baseline_decision == "ALLOW":
        verdict["reason"] = (
            "model-backed review failed closed; deterministic ALLOW baseline "
            "was escalated"
        )
    elif baseline_decision is not None:
        verdict["reason"] = (
            "model-backed review failed closed; deterministic baseline "
            f"{baseline_decision} was preserved"
        )
    else:
        verdict["reason"] = (
            "model-backed review failed closed before producing a verdict"
        )
    verdict["risk_score"] = 100
    verdict["baseline"] = True
    verdict["deterministic_enforced"] = baseline_decision in {"DENY", "ESCALATE"}
    verdict["tool_evidence_verified"] = False
    return verdict


def _client_safe_quirks(quirklog: QuirkLog) -> dict[str, Any]:
    """Return activity-log data without exception messages or exception types."""

    data = quirklog.to_dict()
    for event in data.get("events", []):
        detail = event.get("detail")
        if not isinstance(detail, dict):
            continue
        safe_detail: dict[str, Any] = {}
        for key, value in detail.items():
            normalized = str(key).lower()
            if (
                "error" in normalized
                or "exception" in normalized
                or normalized in {"message", "raw_text", "raw_output", "type"}
                or normalized.endswith("_type")
            ):
                continue
            safe_detail[key] = value
        event["detail"] = safe_detail
    return data


def _model_failure_response(
    *,
    status: int,
    code: str,
    message: str,
    baseline: dict[str, Any] | None,
    quirklog: QuirkLog,
) -> tuple[int, dict[str, Any]]:
    return status, {
        "error": {"code": code, "message": message},
        "verdict": _failure_verdict(baseline),
        "quirks": _client_safe_quirks(quirklog),
    }


def _handle_review(payload: Any) -> tuple[int, dict[str, Any]]:
    if not isinstance(payload, dict):
        return 400, {"error": "request body must be a JSON object"}

    quirklog = QuirkLog()
    request_text = payload.get("request_text", "")
    mode = payload.get("mode", "offline")
    if not isinstance(request_text, str):
        return 400, {"error": "request_text must be a string"}
    if mode not in {"offline", "model"}:
        return 400, {"error": "mode must be 'offline' or 'model'"}

    try:
        request = json.loads(request_text)
    except (TypeError, ValueError) as exc:
        return 400, {
            "error": f"request is not valid JSON: {exc}",
            "quirks": _client_safe_quirks(quirklog),
        }
    if not isinstance(request, dict):
        return 400, {
            "error": "request must be a JSON object",
            "quirks": _client_safe_quirks(quirklog),
        }

    # Policy, rules, prior spend, provider config and agent profile are server
    # configuration. Client-supplied values are intentionally ignored.
    policy, rules, config_findings = load_check_config(
        policy_path=_CONFIG["policy"],
        rules_path=_CONFIG["rules"],
    )
    spent_today = _CONFIG["spent_today"]
    spent_lifetime = _CONFIG["spent_lifetime"]

    if mode == "offline":
        quirklog.record("offline", "deterministic mode via web UI (zero-secret)")
        verdict = run_checks_with_config(
            request,
            policy=policy,
            rules=rules,
            spent_today=spent_today,
            spent_lifetime=spent_lifetime,
            config_findings=config_findings,
        )
        verdict["_run"] = {"mode": "offline"}
        return 200, {"verdict": verdict, "quirks": _client_safe_quirks(quirklog)}

    # Compute the deterministic baseline in the UI process as well. This keeps
    # fail-closed behavior available even when the optional model dependency
    # cannot be imported, and never uses client-supplied policy or spend.
    model_baseline = run_checks_with_config(
        request,
        policy=policy,
        rules=rules,
        spent_today=spent_today,
        spent_lifetime=spent_lifetime,
        config_findings=config_findings,
    )

    try:
        from .agent import review_request
    except ImportError as exc:
        _log_model_failure("model dependency unavailable", exc)
        quirklog.record(
            "dependency_error",
            "model-backed review unavailable because an optional dependency is missing",
        )
        return _model_failure_response(
            status=503,
            code="model_dependency_unavailable",
            message=(
                "Model-backed review is unavailable because an optional "
                "dependency is not installed."
            ),
            baseline=model_baseline,
            quirklog=quirklog,
        )

    quirklog.record("online", "invoking OpenMinion verdict agent via web UI")
    session_id = f"warden-ui-{uuid.uuid4()}"
    try:
        verdict = review_request(
            request,
            policy=policy,
            rules=rules,
            config_findings=config_findings,
            config_path=_CONFIG["config"],
            agent_id=_CONFIG["agent_id"],
            session_id=session_id,
            quirklog=quirklog,
            spent_today=spent_today,
            spent_lifetime=spent_lifetime,
        )
        return 200, {"verdict": verdict, "quirks": _client_safe_quirks(quirklog)}
    except ImportError as exc:
        _log_model_failure("model dependency unavailable", exc)
        quirklog.record(
            "dependency_error",
            "model-backed review unavailable because an optional dependency is missing",
        )
        return _model_failure_response(
            status=503,
            code="model_dependency_unavailable",
            message=(
                "Model-backed review is unavailable because an optional "
                "dependency is not installed."
            ),
            baseline=model_baseline,
            quirklog=quirklog,
        )
    except Exception as exc:  # noqa: BLE001
        _log_model_failure("model-backed review failed", exc)
        quirklog.record("provider_error", "model-backed review failed")
        exception_baseline = getattr(exc, "baseline", None)
        baseline = exception_baseline if isinstance(exception_baseline, dict) else model_baseline
        return _model_failure_response(
            status=502,
            code="model_provider_failure",
            message="Model-backed review failed. See the server log for details.",
            baseline=baseline,
            quirklog=quirklog,
        )


def _bound_hostnames(server: Any) -> set[str]:
    """Return hostnames that identify the server's bound address.

    A wildcard bind also accepts the fixed set of loopback aliases so a local
    reviewer can use either an IPv4 or IPv6 loopback URL without weakening the
    Host allowlist for unrelated names.
    """

    address = getattr(server, "server_address", None)
    actual = str(address[0]) if address else ""
    configured = str(getattr(server, "warden_bound_host", "") or "")
    hostnames: set[str] = set()
    wildcard_bound = False
    for value in (actual, configured):
        value = value.strip().lower()
        if value.startswith("[") and value.endswith("]"):
            value = value[1:-1]
        if not value:
            continue
        hostnames.add(value)
        if value in _WILDCARD_HOSTNAMES:
            wildcard_bound = True
    if wildcard_bound:
        hostnames.update(_LOCALHOST_HOSTNAMES)
    return hostnames


def _bound_port(server: Any) -> int:
    address = getattr(server, "server_address", None)
    configured = getattr(server, "warden_port", None)
    if configured is not None:
        return int(configured)
    return int(address[1]) if address else 0


def _parse_host_authority(value: str) -> tuple[str, int] | None:
    """Parse a Host-style authority without accepting userinfo or paths."""

    if not value or any(char.isspace() for char in value):
        return None
    if any(char in value for char in "/\\@,;"):
        return None
    try:
        parsed = urlsplit(f"//{value}")
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if not hostname or parsed.path not in {"", "/"}:
        return None
    if parsed.query or parsed.fragment:
        return None
    return hostname.lower(), port if port is not None else 80


def _host_is_allowed(server: Any, value: str | None) -> bool:
    parsed = _parse_host_authority(value or "")
    if parsed is None:
        return False
    hostname, port = parsed
    return hostname in _bound_hostnames(server) and port == _bound_port(server)


def _parse_http_origin(value: str, *, referer: bool) -> tuple[str, str, int] | None:
    """Return a normalized HTTP origin, optionally ignoring a Referer path."""

    if not value or any(char.isspace() for char in value):
        return None
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return None
    if parsed.scheme.lower() != "http" or not hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if not referer and (
        parsed.path not in {"", "/"} or parsed.query or parsed.fragment
    ):
        return None
    return parsed.scheme.lower(), hostname.lower(), port if port is not None else 80


def _origin_is_allowed(
    server: Any,
    value: str,
    *,
    referer: bool,
    expected_host: tuple[str, int] | None = None,
) -> bool:
    parsed = _parse_http_origin(value, referer=referer)
    if parsed is None:
        return False
    _, hostname, port = parsed
    if hostname not in _bound_hostnames(server) or port != _bound_port(server):
        return False
    return expected_host is None or (hostname, port) == expected_host


class Handler(BaseHTTPRequestHandler):
    server_version = "Warden"
    sys_version = ""

    def version_string(self) -> str:
        return self.server_version

    def _send(self, code: int, body: str, ctype: str = "application/json") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self' 'unsafe-inline'; connect-src 'self'; "
            "base-uri 'none'; frame-ancestors 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.end_headers()
        self.wfile.write(data)

    def _request_host(self) -> tuple[str, int] | None:
        hosts = self.headers.get_all("Host", failobj=[])
        if len(hosts) != 1:
            return None
        parsed = _parse_host_authority(hosts[0])
        if parsed is None or not _host_is_allowed(self.server, hosts[0]):
            return None
        return parsed

    def _host_is_valid(self) -> bool:
        return self._request_host() is not None

    def _provenance_is_allowed(self) -> bool:
        expected_host = self._request_host()
        if expected_host is None:
            return False
        origins = self.headers.get_all("Origin", failobj=[])
        referers = self.headers.get_all("Referer", failobj=[])
        if len(origins) > 1 or len(referers) > 1:
            return False
        if origins and not _origin_is_allowed(
            self.server,
            origins[0],
            referer=False,
            expected_host=expected_host,
        ):
            return False
        if referers and not _origin_is_allowed(
            self.server,
            referers[0],
            referer=True,
            expected_host=expected_host,
        ):
            return False
        return True

    def _has_json_content_type(self) -> bool:
        content_types = self.headers.get_all("Content-Type", failobj=[])
        if len(content_types) != 1:
            return False
        media_type = content_types[0].split(";", 1)[0].strip().lower()
        return media_type == "application/json"

    def _has_valid_csrf_token(self) -> bool:
        tokens = self.headers.get_all("X-Warden-CSRF", failobj=[])
        if len(tokens) != 1:
            return False
        try:
            return secrets.compare_digest(
                tokens[0].encode("utf-8"), _CSRF_TOKEN.encode("ascii")
            )
        except (UnicodeError, ValueError):
            return False

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_is_valid():
            self._send(400, json.dumps({"error": "invalid Host header"}))
            return
        if not self._provenance_is_allowed():
            self._send(403, json.dumps({"error": "cross-origin request rejected"}))
            return
        if self.path in ("/", "/index.html"):
            self._send(200, HTML, "text/html; charset=utf-8")
        elif self.path == "/api/fixtures":
            self._send(200, json.dumps(_list_fixtures()))
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_is_valid():
            self._send(400, json.dumps({"error": "invalid Host header"}))
            return
        if not self._provenance_is_allowed():
            self._send(403, json.dumps({"error": "cross-origin request rejected"}))
            return
        if not self._has_json_content_type():
            self._send(
                415,
                json.dumps({"error": "Content-Type must be application/json"}),
            )
            return
        if not self._has_valid_csrf_token():
            self._send(403, json.dumps({"error": "invalid CSRF token"}))
            return
        if self.path != "/api/review":
            self._send(404, json.dumps({"error": "not found"}))
            return
        content_length = self.headers.get("Content-Length")
        if content_length is None:
            self._send(411, json.dumps({"error": "Content-Length is required"}))
            return
        try:
            length = int(content_length)
        except ValueError:
            self._send(400, json.dumps({"error": "invalid Content-Length"}))
            return
        if length < 0:
            self._send(400, json.dumps({"error": "invalid Content-Length"}))
            return
        if length > _MAX_BODY_BYTES:
            self._send(413, json.dumps({"error": "request body too large"}))
            return
        raw = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(raw or b"{}")
        except (TypeError, ValueError) as exc:
            self._send(400, json.dumps({"error": f"bad json: {exc}"}))
            return
        status, body = _handle_review(payload)
        self._send(status, json.dumps(body))

    def log_message(self, *_args) -> None:  # silence default logging
        return


HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="warden-csrf-token" content="__WARDEN_CSRF_TOKEN__" />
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
    <h2 style="margin-top:14px">Activity log</h2>
    <pre id="quirks" class="muted">—</pre>
  </section>
</main>
<script>
const $ = (id) => document.getElementById(id);
const csrfToken = document.querySelector('meta[name="warden-csrf-token"]').content;
let fixtures = {};

async function loadFixtures() {
  fixtures = await (await fetch('/api/fixtures')).json();
  const box = $('fixtures');
  box.innerHTML = '';
  Object.keys(fixtures).forEach((name) => {
    const b = document.createElement('button');
    b.textContent = name;
    b.addEventListener('click', () => { $('req').value = fixtures[name]; $('status').textContent = ''; });
    box.appendChild(b);
  });
  const first = Object.keys(fixtures)[0];
  if (first) $('req').value = fixtures[first];
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, function (c) {
    return {38:'&amp;',60:'&lt;',62:'&gt;',34:'&quot;',39:'&#39;'}[c.charCodeAt(0)]
  });
}

function decisionClass(value) {
  var normalized = String(value || '').toUpperCase();
  return ['ALLOW','DENY','ESCALATE'].indexOf(normalized) !== -1 ? normalized : 'ESCALATE';
}

function severityClass(value) {
  var normalized = String(value || '').toUpperCase();
  return ['ERROR','WARN'].indexOf(normalized) !== -1 ? normalized : 'INFO';
}

function renderVerdict(v) {
  if (!v) { $('verdict').innerHTML = '<span class="muted">—</span>'; return; }
  const cls = decisionClass(v.decision);
  const ev = v.evidence || [];
  const rows = ev.map(e => {
    const sev = severityClass(e.severity);
    return `<tr><td>${esc(e.check)}</td>
      <td class="sev-${sev}">${esc(e.severity)}</td>
      <td>${esc(e.message)}</td><td class="muted">${esc(e.detail||'')}</td></tr>`;
  }).join('');
  $('verdict').innerHTML = `
    <div class="row">
      <span class="badge ${cls}">${esc(v.decision||'?')}</span>
      <span class="risk">${esc(v.risk_score ?? '?')}</span><span class="muted">risk</span>
    </div>
    <p>${esc(v.reason||'')}</p>
    ${rows ? `<table><thead><tr><th>check</th><th>severity</th><th>message</th><th>detail</th></tr></thead>
      <tbody>${rows}</tbody></table>` : '<p class="muted">No findings.</p>'}
    <p class="muted">baseline: ${v.baseline === false ? 'false (model)' : 'true (deterministic)'}</p>`;
}

$('run').addEventListener('click', async () => {
  const mode = document.querySelector('input[name=mode]:checked').value;
  $('status').textContent = 'running…';
  try {
    const res = await fetch('/api/review', {
      method: 'POST', headers: {
        'Content-Type': 'application/json',
        'X-Warden-CSRF': csrfToken
      },
      body: JSON.stringify({ request_text: $('req').value, mode })
    });
    const data = await res.json();
    if (data.error) {
      const message = (data.error && typeof data.error === 'object')
        ? data.error.message : data.error;
      $('status').textContent = message;
      renderVerdict(data.verdict || null);
    }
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

HTML = HTML_TEMPLATE.replace(
    "__WARDEN_CSRF_TOKEN__", html_lib.escape(_CSRF_TOKEN, quote=True)
)


def _decimal_arg(value: str) -> Decimal:
    """Parse prior spend exactly, matching the CLI's Decimal semantics."""

    try:
        parsed = Decimal(value)
    except (InvalidOperation, ValueError) as exc:
        raise argparse.ArgumentTypeError(f"invalid decimal value: {value}") from exc
    if not parsed.is_finite() or parsed < 0:
        raise argparse.ArgumentTypeError(
            "prior spend must be a finite, non-negative number"
        )
    return parsed


# Kept for callers of the original UI helper; unlike its old implementation,
# it returns an exact Decimal rather than a binary float.
def _non_negative_float(value: str) -> Decimal:
    return _decimal_arg(value)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden lightweight web UI")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--config", default=None, help="OpenMinion config path (model mode)")
    parser.add_argument("--agent-id", default=None, help="OpenMinion agent id (model mode)")
    parser.add_argument("--policy", default=None, help="policy JSON path")
    parser.add_argument("--rules", default=None, help="pattern rules JSON path")
    parser.add_argument("--spent-today", type=_decimal_arg, default=Decimal("0"))
    parser.add_argument(
        "--spent-lifetime", type=_decimal_arg, default=Decimal("0")
    )
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)

    _CONFIG.update(
        config=args.config,
        agent_id=args.agent_id,
        policy=args.policy,
        rules=args.rules,
        spent_today=args.spent_today,
        spent_lifetime=args.spent_lifetime,
    )

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    server.warden_bound_host = args.host
    server.warden_port = int(server.server_address[1])
    url_host = f"[{args.host}]" if ":" in args.host else args.host
    url = f"http://{url_host}:{server.warden_port}"
    print(f"Warden UI → {url}   (Ctrl+C to stop)")
    if args.host not in {"127.0.0.1", "::1", "localhost"}:
        print(
            "WARNING: this UI has no authentication. Bind it to loopback unless "
            "it is protected by another trusted network layer.",
            file=__import__("sys").stderr,
        )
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
