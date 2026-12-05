"""Compose deterministic check results into a baseline verdict.

``run_checks`` is the single entry point used by both the offline runner and the
OpenMinion agent tool. It runs schema -> pattern -> policy checks and folds the
findings into a deterministic baseline verdict with a 0-100 risk score.

The returned object is a plain ``dict`` (no pydantic) so the offline path stays
dependency-free. The agent layer validates the same shape with a pydantic model.
"""

from __future__ import annotations

from typing import Any

from .pattern import load_rules, scan_request
from .policy import evaluate_policy, load_policy
from .schema import validate_request

_SEVERITY_WEIGHT = {"ERROR": 40, "WARN": 15}


def _risk_score(findings: list[dict[str, str]]) -> int:
    score = 0
    for finding in findings:
        score += _SEVERITY_WEIGHT.get(finding["severity"], 5)
    return max(0, min(100, score))


def _decide(findings: list[dict[str, str]]) -> tuple[str, str]:
    schema_errors = [f for f in findings if f["check"] == "schema" and f["severity"] == "ERROR"]
    errors = [f for f in findings if f["severity"] == "ERROR"]
    warns = [f for f in findings if f["severity"] == "WARN"]

    if schema_errors:
        return "ESCALATE", f"{len(schema_errors)} schema error(s); request is not evaluable"
    if errors:
        first = errors[0]["message"]
        return "DENY", f"{len(errors)} policy/pattern violation(s); first: {first}"
    if warns:
        return "ALLOW", f"no violations; {len(warns)} warning(s) noted"
    return "ALLOW", "all deterministic checks passed"


def run_checks(
    request: Any,
    *,
    policy_path: str | None = None,
    rules_path: str | None = None,
    spent_today: float = 0.0,
    spent_lifetime: float = 0.0,
) -> dict[str, Any]:
    """Run the full deterministic pipeline and return a baseline verdict dict."""

    findings: list[dict[str, str]] = []
    findings.extend(validate_request(request))

    # Only run pattern/policy checks when the request is structurally usable.
    if isinstance(request, dict):
        if rules_path:
            findings.extend(scan_request(request, load_rules(rules_path)))
        policy = load_policy(policy_path)
        findings.extend(
            evaluate_policy(
                request,
                policy,
                spent_today=spent_today,
                spent_lifetime=spent_lifetime,
            )
        )

    decision, reason = _decide(findings)
    return {
        "decision": decision,
        "reason": reason,
        "risk_score": _risk_score(findings),
        "evidence": findings,
        "agent": request.get("agent") if isinstance(request, dict) else None,
        "action": request.get("action") if isinstance(request, dict) else None,
        "baseline": True,
    }