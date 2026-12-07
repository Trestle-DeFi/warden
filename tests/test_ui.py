"""Local UI request-validation tests (no external network or provider calls)."""

from __future__ import annotations

import argparse
import http.client
import json
import logging
import re
import socket
import sys
import threading
from decimal import Decimal
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import ModuleType

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from warden import ui  # noqa: E402
from warden.checks.pattern import load_rules  # noqa: E402

_ROOT = Path(__file__).resolve().parents[1]


_PAYMENT_REQUEST = {
    "agent": "payment-agent",
    "action": "transfer",
    "amount": 10,
    "currency": "USDC",
    "recipient": "0xAllow1111111111111111111111111111111111",
    "payload": "payment",
}
_TEST_POLICY = {
    "per_action_cap": Decimal("50"),
    "daily_cap": Decimal("200"),
    "lifetime_cap": Decimal("500"),
    "allowed_currencies": ["USDC", "USDT", "DAI"],
    "allowlist": [],
}


@pytest.fixture(autouse=True)
def reset_config(monkeypatch):
    original = dict(ui._CONFIG)
    real_rules = load_rules(str(_ROOT / "policy" / "rules.json"))
    monkeypatch.setattr(
        ui,
        "load_check_config",
        lambda **_kwargs: (dict(_TEST_POLICY), real_rules, []),
    )
    # NOTE: Decimal policy values are intentionally accepted by the policy
    # evaluator; the strict JSON loader validates file-backed policies.
    yield
    ui._CONFIG.clear()
    ui._CONFIG.update(original)


@pytest.fixture
def ui_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), ui.Handler)
    server.daemon_threads = True
    server.warden_bound_host = "127.0.0.1"
    server.warden_port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, "127.0.0.1", int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    address_family = socket.AF_INET6


@pytest.fixture(params=["0.0.0.0", "::"])
def wildcard_ui_server(request):
    bound_host = request.param
    server_type = (
        _IPv6ThreadingHTTPServer if bound_host == "::" else ThreadingHTTPServer
    )
    try:
        server = server_type((bound_host, 0), ui.Handler)
    except OSError as exc:
        if bound_host == "::":
            pytest.skip(f"IPv6 wildcard bind unavailable: {exc}")
        raise
    server.daemon_threads = True
    server.warden_bound_host = bound_host
    server.warden_port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, bound_host, int(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _http_request(
    server: ThreadingHTTPServer,
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    connect_host: str = "127.0.0.1",
) -> tuple[int, http.client.HTTPMessage, bytes]:
    port = int(server.server_address[1])
    connection = http.client.HTTPConnection(connect_host, port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.headers, response.read()
    finally:
        connection.close()


def _post_headers(port: int, csrf_token: str) -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "X-Warden-CSRF": csrf_token,
    }


def _review_body() -> bytes:
    return json.dumps(
        {"request_text": json.dumps(_PAYMENT_REQUEST), "mode": "offline"}
    ).encode("utf-8")


def _csrf_from_html(html: str) -> str:
    match = re.search(
        r'<meta name="warden-csrf-token" content="([^"]+)"',
        html,
    )
    assert match is not None
    return match.group(1)


def test_rejects_non_object_body():
    status, body = ui._handle_review(["not", "an", "object"])
    assert status == 400
    assert "JSON object" in body["error"]


def test_rejects_invalid_mode():
    status, body = ui._handle_review({"request_text": "{}", "mode": "admin"})
    assert status == 400
    assert "mode" in body["error"]


def test_rejects_invalid_request_json():
    status, body = ui._handle_review({"request_text": "{", "mode": "offline"})
    assert status == 400
    assert "not valid JSON" in body["error"]


def test_rejects_non_object_request():
    status, body = ui._handle_review({"request_text": "[]", "mode": "offline"})
    assert status == 400
    assert "JSON object" in body["error"]


def test_decimal_prior_spend_parser_is_exact_and_rejects_invalid_values():
    precise = "0.10000000000000000001"
    assert ui._decimal_arg(precise) == Decimal(precise)
    assert ui._non_negative_float(precise) == Decimal(precise)

    for value in ("NaN", "sNaN", "Infinity", "-Infinity", "-0.01", "not-a-number"):
        with pytest.raises(argparse.ArgumentTypeError):
            ui._decimal_arg(value)


def test_exact_prior_spend_is_not_rounded_through_binary_float():
    ui._CONFIG.update(
        spent_today=Decimal("199.99999999999999"),
        spent_lifetime=Decimal("0"),
    )
    request = dict(_PAYMENT_REQUEST)
    request["amount"] = 2e-14

    status, body = ui._handle_review(
        {"request_text": json.dumps(request), "mode": "offline"}
    )

    assert status == 200
    assert body["verdict"]["decision"] == "DENY"
    assert any(
        item["message"] == "amount exceeds daily cap"
        for item in body["verdict"]["evidence"]
    )


def test_offline_review_uses_server_owned_spend():
    ui._CONFIG.update(
        spent_today=Decimal("195"),
        spent_lifetime=Decimal("0"),
    )
    status, body = ui._handle_review(
        {"request_text": json.dumps(_PAYMENT_REQUEST), "mode": "offline"}
    )
    assert status == 200
    assert body["verdict"]["decision"] == "DENY"
    assert any(
        item["message"] == "amount exceeds daily cap"
        for item in body["verdict"]["evidence"]
    )


def test_client_cannot_override_server_spend_policy_rules_or_provider_config(
    monkeypatch,
):
    server_policy = dict(_TEST_POLICY)
    server_rules = load_rules(str(_ROOT / "policy" / "rules.json"))
    loaded: dict[str, object] = {}
    reviewed: dict[str, object] = {}

    def load_server_config(*, policy_path, rules_path):
        loaded["policy_path"] = policy_path
        loaded["rules_path"] = rules_path
        return server_policy, server_rules, []

    def fake_review_request(
        request,
        *,
        policy,
        rules,
        config_findings,
        config_path,
        agent_id,
        session_id,
        quirklog,
        spent_today,
        spent_lifetime,
    ):
        reviewed.update(
            {
                "policy": policy,
                "rules": rules,
                "config_path": config_path,
                "agent_id": agent_id,
                "session_id": session_id,
                "spent_today": spent_today,
                "spent_lifetime": spent_lifetime,
            }
        )
        return {
            "decision": "ALLOW",
            "reason": "fake model verdict",
            "risk_score": 0,
            "evidence": [],
            "baseline": False,
        }

    fake_agent = ModuleType("warden.agent")
    fake_agent.review_request = fake_review_request
    monkeypatch.setattr(ui, "load_check_config", load_server_config)
    monkeypatch.setitem(sys.modules, "warden.agent", fake_agent)
    ui._CONFIG.update(
        policy="/server/policy.json",
        rules="/server/rules.json",
        spent_today=Decimal("1.25"),
        spent_lifetime=Decimal("2.50"),
        config="/server/provider.json",
        agent_id="server-agent",
    )

    status, body = ui._handle_review(
        {
            "request_text": json.dumps(_PAYMENT_REQUEST),
            "mode": "model",
            "policy": "/client/policy.json",
            "rules": "/client/rules.json",
            "spent_today": 195,
            "spent_lifetime": 495,
            "config": "/client/provider.json",
            "agent_id": "client-agent",
            "session_id": "client-session",
        }
    )

    assert status == 200
    assert loaded == {
        "policy_path": "/server/policy.json",
        "rules_path": "/server/rules.json",
    }
    assert reviewed["policy"] is server_policy
    assert reviewed["rules"] is server_rules
    assert reviewed["spent_today"] == Decimal("1.25")
    assert reviewed["spent_lifetime"] == Decimal("2.50")
    assert reviewed["config_path"] == "/server/provider.json"
    assert reviewed["agent_id"] == "server-agent"
    assert reviewed["session_id"] != "client-session"
    assert str(reviewed["session_id"]).startswith("warden-ui-")


def test_model_missing_dependency_returns_structured_503(monkeypatch):
    # A None entry makes the lazy agent import fail without requiring an
    # uninstalled third-party package.
    monkeypatch.setitem(sys.modules, "warden.agent", None)

    status, body = ui._handle_review(
        {"request_text": json.dumps(_PAYMENT_REQUEST), "mode": "model"}
    )

    assert status == 503
    assert body["error"]["code"] == "model_dependency_unavailable"
    assert "dependency" in body["error"]["message"].lower()
    assert body["verdict"]["decision"] == "ESCALATE"


@pytest.mark.parametrize(
    ("baseline_decision", "expected_decision"),
    [("DENY", "DENY"), ("ESCALATE", "ESCALATE"), ("ALLOW", "ESCALATE")],
)
def test_provider_failure_preserves_fail_closed_baseline(
    monkeypatch,
    baseline_decision,
    expected_decision,
):
    secret = "super-secret-provider-message"

    class ProviderFailure(RuntimeError):
        def __init__(self, baseline):
            super().__init__(secret)
            self.baseline = baseline

    baseline = {
        "decision": baseline_decision,
        "reason": f"deterministic {baseline_decision}",
        "risk_score": 10,
        "evidence": [{"check": "test", "severity": "INFO", "message": "safe"}],
        "baseline": True,
    }

    def fail_review_request(*_args, **_kwargs):
        raise ProviderFailure(baseline)

    fake_agent = ModuleType("warden.agent")
    fake_agent.review_request = fail_review_request
    monkeypatch.setitem(sys.modules, "warden.agent", fake_agent)

    # The exception's baseline is authoritative for provider failures; the UI's
    # independently computed baseline is only the fallback.
    status, body = ui._handle_review(
        {"request_text": json.dumps(_PAYMENT_REQUEST), "mode": "model"}
    )

    assert status == 502
    assert body["error"]["code"] == "model_provider_failure"
    assert body["verdict"]["decision"] == expected_decision
    assert body["verdict"]["evidence"] == baseline["evidence"]
    assert expected_decision in {"DENY", "ESCALATE"}


def test_provider_exception_is_not_leaked_to_browser_or_browser_logs(
    monkeypatch,
    caplog,
):
    secret = "provider-secret-must-not-leak"

    class ProviderFailure(RuntimeError):
        pass

    def fail_review_request(*_args, **kwargs):
        kwargs["quirklog"].record(
            "cleanup",
            "agent close failed",
            error=secret,
            type="ProviderFailure",
        )
        raise ProviderFailure(secret)

    fake_agent = ModuleType("warden.agent")
    fake_agent.review_request = fail_review_request
    monkeypatch.setitem(sys.modules, "warden.agent", fake_agent)
    caplog.set_level(logging.ERROR, logger=ui._LOGGER.name)

    status, body = ui._handle_review(
        {"request_text": json.dumps(_PAYMENT_REQUEST), "mode": "model"}
    )

    serialized = json.dumps(body)
    assert status == 502
    assert secret not in serialized
    assert "ProviderFailure" not in serialized
    assert secret not in caplog.text
    assert "ProviderFailure" in caplog.text


def test_http_get_embeds_csrf_token_and_sets_security_headers(ui_server):
    server, _host, _port = ui_server
    status, headers, raw = _http_request(server, "GET", "/")

    html = raw.decode("utf-8")
    assert status == 200
    assert _csrf_from_html(html) == ui._CSRF_TOKEN
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert "default-src 'self'" in headers["Content-Security-Policy"]
    assert "camera=()" in headers["Permissions-Policy"]
    assert headers["Cross-Origin-Opener-Policy"] == "same-origin"
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"


def test_http_post_requires_json_content_type(ui_server):
    server, _host, port = ui_server
    headers = {"X-Warden-CSRF": ui._CSRF_TOKEN}

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers=headers,
    )
    assert status == 415

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**headers, "Content-Type": "text/plain"},
    )
    assert status == 415


def test_http_post_rejects_invalid_host(ui_server):
    server, _host, port = ui_server
    headers = _post_headers(port, ui._CSRF_TOKEN)

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**headers, "Host": f"evil.example:{port}"},
    )
    assert status == 400

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**headers, "Host": "127.0.0.1:1"},
    )
    assert status == 400


def test_http_wildcard_bind_accepts_bound_address_and_localhost_aliases(
    wildcard_ui_server,
):
    server, bound_host, port = wildcard_ui_server
    connect_host = "127.0.0.1" if bound_host == "0.0.0.0" else "::1"
    bound_authority = (
        f"[{bound_host}]:{port}" if ":" in bound_host else f"{bound_host}:{port}"
    )
    allowed_hosts = (
        bound_authority,
        f"localhost:{port}",
        f"127.0.0.1:{port}",
        f"[::1]:{port}",
    )

    for host in allowed_hosts:
        status, _headers, _raw = _http_request(
            server,
            "GET",
            "/",
            headers={"Host": host},
            connect_host=connect_host,
        )
        assert status == 200, host


def test_http_wildcard_bind_rejects_unrelated_hosts(wildcard_ui_server):
    server, bound_host, port = wildcard_ui_server
    connect_host = "127.0.0.1" if bound_host == "0.0.0.0" else "::1"
    other_wildcard = "[::]" if bound_host == "0.0.0.0" else "0.0.0.0"

    for host in (
        f"evil.example:{port}",
        f"{other_wildcard}:{port}",
        f"localhost:{port + 1}",
    ):
        status, _headers, _raw = _http_request(
            server,
            "GET",
            "/",
            headers={"Host": host},
            connect_host=connect_host,
        )
        assert status == 400, host


def test_http_strict_loopback_bind_does_not_accept_other_localhost_aliases(
    ui_server,
):
    server, _host, port = ui_server

    for host in (f"localhost:{port}", f"[::1]:{port}"):
        status, _headers, _raw = _http_request(
            server,
            "GET",
            "/",
            headers={"Host": host},
        )
        assert status == 400, host


def test_http_wildcard_bind_preserves_request_protections(wildcard_ui_server):
    server, _bound_host, port = wildcard_ui_server
    connect_host = (
        "::1" if server.address_family == socket.AF_INET6 else "127.0.0.1"
    )
    host = f"localhost:{port}"
    valid_headers = {**_post_headers(port, ui._CSRF_TOKEN), "Host": host}

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers=valid_headers,
        connect_host=connect_host,
    )
    assert status == 200

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**valid_headers, "Origin": f"http://{host}"},
        connect_host=connect_host,
    )
    assert status == 200

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**valid_headers, "Referer": f"http://{host}/review"},
        connect_host=connect_host,
    )
    assert status == 200

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**valid_headers, "Content-Type": "text/plain"},
        connect_host=connect_host,
    )
    assert status == 415

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**valid_headers, "X-Warden-CSRF": "wrong-token"},
        connect_host=connect_host,
    )
    assert status == 403

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**valid_headers, "Origin": f"http://evil.example:{port}"},
        connect_host=connect_host,
    )
    assert status == 403

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**valid_headers, "Referer": f"http://evil.example:{port}/attack"},
        connect_host=connect_host,
    )
    assert status == 403


def test_http_rejects_cross_origin_origin_or_referer(ui_server):
    server, _host, port = ui_server
    headers = _post_headers(port, ui._CSRF_TOKEN)

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**headers, "Origin": f"http://evil.example:{port}"},
    )
    assert status == 403

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**headers, "Referer": f"http://evil.example:{port}/attack"},
    )
    assert status == 403


def test_http_post_requires_valid_csrf_token(ui_server):
    server, _host, port = ui_server
    headers = _post_headers(port, ui._CSRF_TOKEN)

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={"Content-Type": "application/json"},
    )
    assert status == 403

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**headers, "X-Warden-CSRF": "wrong-token"},
    )
    assert status == 403


def test_http_post_accepts_absent_or_same_origin_provenance_and_valid_csrf(ui_server):
    server, _host, port = ui_server
    headers = _post_headers(port, ui._CSRF_TOKEN)

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers=headers,
    )
    assert status == 200

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**headers, "Origin": f"http://127.0.0.1:{port}"},
    )
    assert status == 200

    status, _headers, _raw = _http_request(
        server,
        "POST",
        "/api/review",
        body=_review_body(),
        headers={**headers, "Referer": f"http://127.0.0.1:{port}/review"},
    )
    assert status == 200


def test_html_escaping_helper_and_css_class_whitelists_are_preserved():
    html = ui.HTML
    assert "&" in html
    assert "<" in html
    assert ">" in html
    assert '\"' in html
    assert "'" in html
    assert "replace(/[&<>\"']/g" in html
    assert "['ALLOW','DENY','ESCALATE'].indexOf(normalized)" in html
    assert "['ERROR','WARN'].indexOf(normalized)" in html
    assert "onclick=" not in html
    assert "addEventListener('click'" in html


def _inline_scripts(html: str) -> list[str]:
    return re.findall(r"<script>(.*?)</script>", html, re.S)


def test_inline_script_is_syntactically_balanced():
    """The served page must contain parseable JavaScript.

    A single mismatched brace in the template breaks the whole script, so the
    page loads but never initializes: no fixture buttons are rendered and the
    "Run guard" button does nothing.  This guard catches that class of typo
    without needing a JavaScript engine.
    """

    scripts = _inline_scripts(ui.HTML)
    assert scripts, "the local UI page must ship an inline script"
    for script in scripts:
        # Strip strings, template literals and comments so only real code
        # punctuation is counted.
        code = re.sub(r"/\*.*?\*/", "", script, flags=re.S)
        code = re.sub(r"//[^\n]*", "", code)
        code = re.sub(r"'(\\.|[^'\\\n])*'", "''", code)
        code = re.sub(r'"(\\.|[^"\\\n])*"', '""', code)
        code = re.sub(r"`(\\.|[^`\\])*`", "``", code)
        assert code.count("(") == code.count(")"), "unbalanced parentheses in inline script"
        assert code.count("{") == code.count("}"), "unbalanced braces in inline script"
        assert code.count("[") == code.count("]"), "unbalanced brackets in inline script"


def test_static_browser_demo_script_is_syntactically_balanced():
    """The dependency-free browser demo must contain parseable JavaScript."""

    demo = _ROOT / "docs" / "index.html"
    scripts = _inline_scripts(demo.read_text(encoding="utf-8"))
    assert scripts, "the static demo page must ship an inline script"
    for script in scripts:
        code = re.sub(r"/\*.*?\*/", "", script, flags=re.S)
        code = re.sub(r"//[^\n]*", "", code)
        code = re.sub(r"'(\\.|[^'\\\n])*'", "''", code)
        code = re.sub(r'"(\\.|[^"\\\n])*"', '""', code)
        code = re.sub(r"`(\\.|[^`\\])*`", "``", code)
        assert code.count("(") == code.count(")"), "unbalanced parentheses in demo script"
        assert code.count("{") == code.count("}"), "unbalanced braces in demo script"
        assert code.count("[") == code.count("]"), "unbalanced brackets in demo script"
