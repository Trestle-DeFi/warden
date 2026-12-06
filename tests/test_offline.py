"""End-to-end offline runner tests — the zero-secret reproducible path."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from warden.run import main  # noqa: E402

_ROOT = Path(__file__).resolve().parents[1]


def _run(request: str, tmp_path: Path, *extra: str) -> dict:
    out = tmp_path / "verdict.json"
    quirk = tmp_path / "quirk"
    code = main(
        [
            "--request",
            str(_ROOT / "examples" / request),
            "--offline",
            "--out",
            str(out),
            "--quirk-log",
            str(quirk),
            *extra,
        ]
    )
    assert code == 0
    assert quirk.with_suffix(".json").exists()
    return json.loads(out.read_text())


def test_offline_legit(tmp_path: Path):
    verdict = _run("request_legit.json", tmp_path)
    assert verdict["decision"] == "ALLOW"
    assert verdict["_run"]["mode"] == "offline"


def test_offline_denies_over_cap(tmp_path: Path):
    verdict = _run("request_over_cap.json", tmp_path)
    assert verdict["decision"] == "DENY"
    assert any(e["check"] == "policy" for e in verdict["evidence"])


def test_offline_writes_audit_artifacts(tmp_path: Path):
    artifacts = tmp_path / "artifacts"
    _run("request_over_cap.json", tmp_path, "--artifacts-dir", str(artifacts))
    facts = json.loads((artifacts / "facts.json").read_text())
    verdict = json.loads((artifacts / "verdict.json").read_text())
    report = (artifacts / "report.md").read_text()
    assert facts["decision"] == "DENY"
    assert verdict["decision"] == "DENY"
    assert "amount exceeds per-action cap" in report


def test_audit_artifacts_redact_request_content(tmp_path: Path):
    artifacts = tmp_path / "artifacts"
    secret = "sk-abcdefghijklmnopqrstuvwxyz123456"
    request = tmp_path / "request.json"
    request.write_text(
        json.dumps(
            {
                "agent": "payment-agent",
                "action": "transfer",
                "amount": 10,
                "currency": "USDC",
                "recipient": "0xAllow1111111111111111111111111111111111",
                "payload": secret,
            }
        ),
        encoding="utf-8",
    )
    code = main(
        [
            "--request",
            str(request),
            "--offline",
            "--artifacts-dir",
            str(artifacts),
        ]
    )
    assert code == 0
    for name in ("facts.json", "verdict.json", "report.md"):
        assert secret not in (artifacts / name).read_text()
    facts = json.loads((artifacts / "facts.json").read_text())
    assert facts["request"]["payload"]["redacted"] is True
    assert len(facts["request"]["payload"]["sha256"]) == 64


def test_invalid_request_returns_error_not_traceback(tmp_path: Path):
    request = tmp_path / "bad.json"
    request.write_text("{", encoding="utf-8")
    assert main(["--request", str(request), "--offline"]) == 2


def test_invalid_spend_is_rejected_by_cli(tmp_path: Path):
    with pytest.raises(SystemExit) as exc_info:
        main(
            [
                "--request",
                str(_ROOT / "examples" / "request_legit.json"),
                "--offline",
                "--spent-today",
                "not-a-number",
            ]
        )
    assert exc_info.value.code == 2


def test_model_provider_failure_emits_fail_closed_verdict_without_secret(
    tmp_path,
    monkeypatch,
    capsys,
):
    secret = "provider-secret-must-not-leak"
    baseline = {
        "decision": "DENY",
        "reason": "deterministic DENY",
        "risk_score": 10,
        "evidence": [{"check": "policy", "severity": "ERROR", "message": "blocked"}],
        "baseline": True,
    }

    class ProviderFailure(RuntimeError):
        def __init__(self):
            super().__init__(secret)
            self.baseline = baseline

    fake_agent = types.ModuleType("warden.agent")

    def fail_review_request(*_args, **_kwargs):
        raise ProviderFailure()

    fake_agent.review_request = fail_review_request
    monkeypatch.setitem(sys.modules, "warden.agent", fake_agent)

    out = tmp_path / "verdict.json"
    quirk = tmp_path / "quirk"
    code = main(
        [
            "--request",
            str(_ROOT / "examples" / "request_over_cap.json"),
            "--out",
            str(out),
            "--quirk-log",
            str(quirk),
        ]
    )

    captured = capsys.readouterr()
    assert code == 1
    verdict = json.loads(out.read_text(encoding="utf-8"))
    assert verdict["decision"] == "DENY"
    assert verdict["deterministic_enforced"] is True
    assert verdict["tool_evidence_verified"] is False
    assert "DENY" in captured.out
    assert secret not in captured.out
    assert secret not in captured.err
    assert secret not in quirk.with_suffix(".json").read_text(encoding="utf-8")
    assert secret not in quirk.with_suffix(".md").read_text(encoding="utf-8")
