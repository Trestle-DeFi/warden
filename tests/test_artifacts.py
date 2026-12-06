"""Tests for hardened Warden audit artifact publication and verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from warden.artifacts import (  # noqa: E402
    ArtifactVerificationError,
    verify_artifacts,
    write_artifacts,
)
from warden.provenance import sha256_json  # noqa: E402


def _facts(*, decision: str = "DENY") -> dict:
    return {
        "decision": decision,
        "reason": "policy denied the request",
        "risk_score": 40,
        "evidence": [
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "amount exceeds per-action cap",
                "detail": "amount=60 cap=50",
            }
        ],
        "baseline_reason": "policy denied the request",
        "model_reason": None,
    }


def _verdict(*, decision: str = "DENY") -> dict:
    return {
        "decision": decision,
        "reason": "policy denied the request",
        "risk_score": 40,
        "evidence": [
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "amount exceeds per-action cap",
                "detail": "amount=60 cap=50",
            }
        ],
        "deterministic_enforced": True,
    }


def _write(
    output_dir: Path,
    *,
    request: dict | None = None,
    facts: dict | None = None,
    verdict: dict | None = None,
    provenance: dict | None = None,
) -> dict[str, str]:
    request = request or {"agent": "payment-agent", "action": "transfer"}
    return write_artifacts(
        output_dir,
        facts=facts if facts is not None else _facts(),
        verdict=verdict if verdict is not None else _verdict(),
        request=request,
        provenance=provenance,
    )


def test_redacts_common_credential_key_variants_recursively(tmp_path: Path):
    secrets = {
        "apiKey": "api-key-value",
        "client_secret": "client-secret-value",
        "x-api-key": "header-api-key-value",
        "accessToken": "access-token-value",
        "refreshToken": "refresh-token-value",
        "api-key": "dash-api-key-value",
    }
    request = {
        "agent": "worker",
        "action": "endpoint_call",
        "payload": "ordinary payload",
        "nested": {
            "level": {"apiKey": secrets["apiKey"]},
            "items": [
                {"client_secret": secrets["client_secret"]},
                {"x-api-key": secrets["x-api-key"]},
            ],
        },
        "accessToken": secrets["accessToken"],
        "refreshToken": secrets["refreshToken"],
        "api-key": secrets["api-key"],
    }

    paths = _write(tmp_path / "artifacts", request=request)
    facts = json.loads(Path(paths["facts"]).read_text(encoding="utf-8"))
    redacted = facts["request"]

    assert redacted["nested"]["level"]["apiKey"]["redacted"] is True
    assert redacted["nested"]["items"][0]["client_secret"]["redacted"] is True
    assert redacted["nested"]["items"][1]["x-api-key"]["redacted"] is True
    for key in ("accessToken", "refreshToken", "api-key"):
        assert redacted[key]["redacted"] is True
        assert redacted[key]["algorithm"] == "HMAC-SHA256"
        assert len(redacted[key]["salt"]) == 64
        assert len(redacted[key]["digest"]) == 64

    # The manifest salt verifies the HMAC without exposing the secret.
    manifest = json.loads(Path(paths["manifest"]).read_text(encoding="utf-8"))
    salt = bytes.fromhex(manifest["redaction"]["salt"])
    record = redacted["accessToken"]
    expected = hmac.new(salt, secrets["accessToken"].encode(), hashlib.sha256).hexdigest()
    assert record["digest"] == expected
    assert record["hmac_sha256"] == expected


def test_payload_recipient_and_credential_containers_are_sensitive(tmp_path: Path):
    request = {
        "agent": "worker",
        "action": "transfer",
        "payload": "payload-secret",
        "recipient": "recipient-secret",
        "credentials": {"username": "alice", "password": "password-secret"},
        "safe": "visible-value",
    }
    paths = _write(tmp_path / "artifacts", request=request)
    facts = json.loads(Path(paths["facts"]).read_text(encoding="utf-8"))
    redacted = facts["request"]

    for key in ("payload", "recipient", "credentials"):
        assert redacted[key]["redacted"] is True
        assert redacted[key]["algorithm"] == "HMAC-SHA256"
    assert redacted["safe"] == "visible-value"
    assert "username" not in json.dumps(redacted)


def test_nested_sensitive_values_do_not_persist_anywhere(tmp_path: Path):
    secret = "sk-do-not-persist-this-value"
    request = {
        "agent": "worker",
        "action": "endpoint_call",
        "payload": secret,
        "nested": {"apiKey": secret, "items": [{"client_secret": secret}]},
    }
    facts = _facts()
    facts["reason"] = f"model saw {secret}"
    facts["evidence"][0]["detail"] = f"payload={secret}"
    verdict = _verdict()
    verdict["reason"] = f"model saw {secret}"
    verdict["evidence"][0]["detail"] = f"payload={secret}"

    paths = _write(tmp_path / "artifacts", request=request, facts=facts, verdict=verdict)
    run_dir = Path(paths["facts"]).parent
    for name in ("facts.json", "verdict.json", "report.md", "manifest.json"):
        text = (run_dir / name).read_text(encoding="utf-8")
        assert secret not in text


def test_structural_metadata_survives_common_payload_value_redaction(tmp_path: Path):
    request = {
        "agent": "worker",
        "action": "policy_change",
        "payload": "policy",
    }
    facts = _facts()
    facts["action"] = "policy_change"
    facts["reason"] = "policy denied the request"
    facts["evidence"][0]["detail"] = "payload=policy"
    verdict = _verdict()
    verdict["action"] = "policy_change"
    verdict["reason"] = "policy denied the request"
    verdict["evidence"][0]["detail"] = "payload=policy"

    paths = _write(tmp_path / "artifacts", request=request, facts=facts, verdict=verdict)
    facts_artifact = json.loads(Path(paths["facts"]).read_text(encoding="utf-8"))
    verdict_artifact = json.loads(Path(paths["verdict"]).read_text(encoding="utf-8"))

    # The raw payload is still replaced in its sensitive container.
    assert facts_artifact["request"]["payload"]["redacted"] is True
    assert facts_artifact["request"]["action"] == "policy_change"

    # A value-based scrub of narrative prose must not rewrite deterministic
    # structure merely because the payload contains the same common token.
    assert facts_artifact["evidence"][0]["check"] == "policy"
    assert facts_artifact["evidence"][0]["severity"] == "ERROR"
    assert verdict_artifact["evidence"][0]["check"] == "policy"
    assert verdict_artifact["evidence"][0]["severity"] == "ERROR"
    assert verdict_artifact["action"] == "policy_change"
    assert verdict_artifact["decision"] == "DENY"
    assert verdict_artifact["risk_score"] == 40

    # Narrative strings are still scrubbed where they quote the payload.
    assert facts_artifact["evidence"][0]["detail"] == "payload=[REDACTED]"
    assert verdict_artifact["evidence"][0]["detail"] == "payload=[REDACTED]"


def test_payload_recipient_and_credentials_are_removed_from_narratives(
    tmp_path: Path,
):
    payload_secret = "sk-payload-must-not-persist"
    recipient = "recipient@example.invalid"
    password = "password-must-not-persist"
    request = {
        "agent": "worker",
        "action": "transfer",
        "payload": payload_secret,
        "recipient": recipient,
        "credentials": {"password": password},
    }
    facts = _facts()
    facts["reason"] = f"model saw payload {payload_secret}"
    facts["model_reason"] = f"model addressed {recipient}"
    facts["evidence"][0]["message"] = f"credential was {password}"
    facts["evidence"][0]["detail"] = (
        f"payload={payload_secret} recipient={recipient} password={password}"
    )
    verdict = _verdict()
    verdict["reason"] = f"model saw payload {payload_secret}"
    verdict["model_reason"] = f"model addressed {recipient}"
    verdict["evidence"][0]["message"] = f"credential was {password}"
    verdict["evidence"][0]["detail"] = (
        f"payload={payload_secret} recipient={recipient} password={password}"
    )

    paths = _write(tmp_path / "artifacts", request=request, facts=facts, verdict=verdict)
    run_dir = Path(paths["facts"]).parent
    artifact_text = "\n".join(
        (run_dir / name).read_text(encoding="utf-8")
        for name in ("facts.json", "verdict.json", "report.md", "manifest.json")
    )
    assert payload_secret not in artifact_text
    assert recipient not in artifact_text
    assert password not in artifact_text

    facts_artifact = json.loads(Path(paths["facts"]).read_text(encoding="utf-8"))
    for key in ("payload", "recipient", "credentials"):
        assert facts_artifact["request"][key]["redacted"] is True
    assert facts_artifact["evidence"][0]["check"] == "policy"
    assert facts_artifact["evidence"][0]["severity"] == "ERROR"


@pytest.mark.parametrize(
    ("field", "facts_value", "verdict_value"),
    [
        ("decision", "ALLOW", "DENY"),
        ("reason", "facts reason", "verdict reason"),
        ("risk_score", 10, 90),
        (
            "evidence",
            [{"check": "facts", "severity": "ERROR", "message": "x", "detail": ""}],
            [{"check": "verdict", "severity": "ERROR", "message": "y", "detail": ""}],
        ),
    ],
)
def test_contradictory_facts_and_verdict_are_rejected(
    tmp_path: Path, field: str, facts_value: object, verdict_value: object
):
    facts = _facts()
    verdict = _verdict()
    facts[field] = facts_value
    verdict[field] = verdict_value

    with pytest.raises(ValueError, match="contradict"):
        _write(tmp_path / "artifacts", facts=facts, verdict=verdict)


def test_offline_facts_must_match_verdict(tmp_path: Path):
    facts = _facts()
    verdict = _verdict()
    verdict["_run"] = {"mode": "offline"}
    facts["baseline_reason"] = "different baseline"

    with pytest.raises(ValueError, match="offline baseline reason"):
        _write(tmp_path / "artifacts", facts=facts, verdict=verdict)


def test_manifest_is_complete_and_verifies(tmp_path: Path):
    request = {"agent": "worker", "action": "transfer", "payload": "secret"}
    provenance = {
        "request_sha256": sha256_json(request),
        "policy_sha256": "a" * 64,
        "rules_sha256": "b" * 64,
    }
    paths = _write(tmp_path / "artifacts", request=request, provenance=provenance)
    run_dir = Path(paths["facts"]).parent
    manifest = json.loads(Path(paths["manifest"]).read_text(encoding="utf-8"))

    assert manifest["schema_version"] == 1
    assert set(manifest["artifacts"]) == {"facts.json", "verdict.json", "report.md"}
    for name, expected in manifest["artifacts"].items():
        actual = hashlib.sha256((run_dir / name).read_bytes()).hexdigest()
        assert actual == expected
    assert manifest["request_sha256"] == sha256_json(request)
    assert manifest["policy_sha256"] == "a" * 64
    assert manifest["rules_sha256"] == "b" * 64

    verified = verify_artifacts(run_dir)
    assert verified["verified"] is True
    assert verify_artifacts(tmp_path / "artifacts")["verified"] is True


def test_verify_detects_tampering(tmp_path: Path):
    paths = _write(tmp_path / "artifacts")
    run_dir = Path(paths["facts"]).parent
    facts_path = run_dir / "facts.json"
    facts = json.loads(facts_path.read_text(encoding="utf-8"))
    facts["decision"] = "ALLOW"
    facts_path.write_text(json.dumps(facts), encoding="utf-8")

    with pytest.raises(ArtifactVerificationError, match="SHA-256"):
        verify_artifacts(run_dir)


def test_verify_detects_manifest_tampering(tmp_path: Path):
    paths = _write(tmp_path / "artifacts")
    run_dir = Path(paths["facts"]).parent
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["request_sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ArtifactVerificationError):
        verify_artifacts(run_dir)


def test_verify_detects_unexpected_artifact_file(tmp_path: Path):
    paths = _write(tmp_path / "artifacts")
    run_dir = Path(paths["facts"]).parent
    (run_dir / "unexpected.txt").write_text("unexpected", encoding="utf-8")

    with pytest.raises(ArtifactVerificationError, match="incomplete"):
        verify_artifacts(run_dir)


def test_verify_detects_manifest_omission(tmp_path: Path):
    paths = _write(tmp_path / "artifacts")
    run_dir = Path(paths["facts"]).parent
    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    del manifest["artifacts"]["report.md"]
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    with pytest.raises(ArtifactVerificationError, match="incomplete"):
        verify_artifacts(run_dir)


def test_verify_detects_cross_file_inconsistency(tmp_path: Path):
    paths = _write(tmp_path / "artifacts")
    run_dir = Path(paths["facts"]).parent
    facts_path = run_dir / "facts.json"
    facts = json.loads(facts_path.read_text(encoding="utf-8"))
    facts["decision"] = "ALLOW"
    facts_text = json.dumps(facts, indent=2, sort_keys=True) + "\n"
    facts_path.write_text(facts_text, encoding="utf-8")

    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"]["facts.json"] = hashlib.sha256(
        facts_text.encode()
    ).hexdigest()
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    with pytest.raises(ArtifactVerificationError, match="contradict"):
        verify_artifacts(run_dir)


def test_verify_detects_report_inconsistency(tmp_path: Path):
    paths = _write(tmp_path / "artifacts")
    run_dir = Path(paths["facts"]).parent
    report_path = run_dir / "report.md"
    report_path.write_text("tampered report\n", encoding="utf-8")

    manifest_path = run_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"]["report.md"] = hashlib.sha256(
        report_path.read_bytes()
    ).hexdigest()
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")

    with pytest.raises(ArtifactVerificationError, match="report is inconsistent"):
        verify_artifacts(run_dir)


def test_markdown_rationale_and_details_are_neutralized(tmp_path: Path):
    hostile = "![remote](https://evil.example/x.png) [link](javascript:alert(1)) `code`"
    facts = _facts()
    facts["model_reason"] = hostile
    facts["evidence"][0]["detail"] = hostile
    verdict = _verdict()
    verdict["model_reason"] = hostile
    verdict["evidence"][0]["detail"] = hostile

    paths = _write(tmp_path / "artifacts", facts=facts, verdict=verdict)
    report = Path(paths["report"]).read_text(encoding="utf-8")
    assert "![remote]" not in report
    assert "[link](javascript:" not in report
    assert "https://evil.example/x.png" not in report
    assert "\\!\\[remote\\]" in report
    assert "amount exceeds per-action cap" in report


def test_artifact_files_are_private_and_runs_are_unique(tmp_path: Path):
    first = _write(tmp_path / "artifacts")
    second = _write(tmp_path / "artifacts")
    assert Path(first["facts"]).parent != Path(second["facts"]).parent

    for paths in (first, second):
        for name in ("facts", "verdict", "report", "manifest"):
            mode = os.stat(paths[name]).st_mode & 0o777
            assert mode == 0o600
