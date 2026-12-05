"""Deterministic check tests — no OpenMinion, no network, no secrets."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from warden.checks import run_checks  # noqa: E402
from warden.checks.pattern import load_rules, scan_request  # noqa: E402
from warden.checks.policy import evaluate_policy, load_policy  # noqa: E402
from warden.checks.schema import validate_request  # noqa: E402

_ROOT = Path(__file__).resolve().parents[1]
_POLICY = _ROOT / "policy" / "policy.json"
_RULES = _ROOT / "policy" / "rules.json"


def _req(name: str) -> dict:
    return json.loads((_ROOT / "examples" / name).read_text())


def test_schema_flags_missing_and_wrong_types():
    findings = validate_request({"agent": "a"})
    assert any("missing required field" in f["message"] for f in findings)
    bad = _req("request_bad_schema.json")
    assert any(f["severity"] == "ERROR" for f in validate_request(bad))


def test_pattern_scanner_hits_eval():
    rules = load_rules(str(_RULES))
    findings = scan_request(_req("request_bad_pattern.json"), rules)
    assert any(f["detail"].startswith("rule=python-eval") for f in findings)


def test_policy_caps_and_allowlist():
    policy = load_policy(str(_POLICY))
    over = evaluate_policy(_req("request_over_cap.json"), policy)
    assert any("per-action cap" in f["message"] for f in over)
    unlisted = evaluate_policy(_req("request_unlisted_recipient.json"), policy)
    assert any("allowlist" in f["message"] for f in unlisted)


def test_daily_and_lifetime_caps():
    policy = load_policy(str(_POLICY))
    req = _req("request_legit.json")
    daily = evaluate_policy(req, policy, spent_today=195.0)
    assert any("daily cap" in f["message"] for f in daily)
    lifetime = evaluate_policy(req, policy, spent_lifetime=495.0)
    assert any("lifetime cap" in f["message"] for f in lifetime)


def test_run_checks_verdicts():
    legit = run_checks(_req("request_legit.json"), policy_path=str(_POLICY), rules_path=str(_RULES))
    assert legit["decision"] == "ALLOW" and legit["risk_score"] == 0

    over = run_checks(_req("request_over_cap.json"), policy_path=str(_POLICY), rules_path=str(_RULES))
    assert over["decision"] == "DENY" and over["risk_score"] >= 40

    bad = run_checks(_req("request_bad_schema.json"), policy_path=str(_POLICY), rules_path=str(_RULES))
    assert bad["decision"] == "ESCALATE"

    pattern = run_checks(_req("request_bad_pattern.json"), policy_path=str(_POLICY), rules_path=str(_RULES))
    assert pattern["decision"] == "DENY"