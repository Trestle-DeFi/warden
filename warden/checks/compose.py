"""Compose deterministic check results into a baseline verdict.

``run_checks`` is the single entry point used by both the offline runner and the
OpenMinion agent tool. It runs schema -> pattern -> policy checks and folds the
findings into a deterministic baseline verdict with a 0-100 risk score.

The returned object is a plain ``dict`` (no pydantic) so the offline path stays
dependency-free. The agent layer validates the same shape with a pydantic model.
"""

from __future__ import annotations

from typing import Any

from .pattern import CompiledRules, load_rules, scan_request, validate_rules
from .policy import evaluate_policy, load_policy, validate_policy
from .schema import validate_request

_SEVERITY_WEIGHT = {"ERROR": 40, "WARN": 15}


def _risk_score(findings: list[dict[str, str]]) -> int:
    score = 0
    for finding in findings:
        score += _SEVERITY_WEIGHT.get(finding["severity"], 5)
    return max(0, min(100, score))


def _decide(findings: list[dict[str, str]]) -> tuple[str, str]:
    schema_errors = [
        finding
        for finding in findings
        if finding["check"] == "schema" and finding["severity"] == "ERROR"
    ]
    errors = [finding for finding in findings if finding["severity"] == "ERROR"]
    warns = [finding for finding in findings if finding["severity"] == "WARN"]

    if schema_errors:
        return "ESCALATE", f"{len(schema_errors)} schema error(s); request is not evaluable"
    if errors:
        first = errors[0]["message"]
        return "DENY", f"{len(errors)} policy/pattern violation(s); first: {first}"
    if warns:
        return "ESCALATE", f"{len(warns)} warning(s) require human review"
    return "ALLOW", "all deterministic checks passed"


def _config_finding(check: str, message: str, detail: str) -> dict[str, str]:
    return {
        "check": check,
        "severity": "ERROR",
        "message": message,
        "detail": detail,
    }


def load_check_config(
    *,
    policy_path: str | None = None,
    rules_path: str | None = None,
) -> tuple[dict[str, Any] | None, CompiledRules | None, list[dict[str, str]]]:
    """Load policy and rules once, returning fail-closed config findings."""

    findings: list[dict[str, str]] = []
    try:
        policy = load_policy(policy_path)
    except (OSError, TypeError, ValueError) as exc:
        policy = None
        findings.append(
            _config_finding(
                "policy",
                "could not load active policy",
                str(exc),
            )
        )

    try:
        rules = load_rules(rules_path)
    except (OSError, TypeError, ValueError) as exc:
        rules = None
        findings.append(
            _config_finding(
                "pattern",
                "could not load pattern rules",
                str(exc),
            )
        )
    return policy, rules, findings


def run_checks_with_config(
    request: Any,
    *,
    policy: dict[str, Any] | None,
    rules: list[dict[str, Any]] | None,
    spent_today: float | int = 0,
    spent_lifetime: float | int = 0,
    config_findings: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Run checks against an already-loaded, immutable configuration snapshot.

    Callers that use this lower-level API may pass unvalidated configuration.
    Malformed policy/rules therefore fail closed here as well as in the file
    loaders.
    """

    findings: list[dict[str, str]] = []
    findings.extend(validate_request(request))
    findings.extend(config_findings or [])
    findings.extend(validate_check_config(policy=policy, rules=rules))

    if rules is None:
        findings.append(
            _config_finding("pattern", "pattern rules are not available", "")
        )
    if policy is None:
        findings.append(_config_finding("policy", "active policy is not available", ""))

    if isinstance(request, dict):
        if rules is not None:
            try:
                findings.extend(scan_request(request, rules))
            except (OSError, TypeError, ValueError, KeyError) as exc:
                findings.append(
                    _config_finding(
                        "pattern",
                        "could not evaluate pattern rules",
                        str(exc),
                    )
                )
        if policy is not None:
            try:
                findings.extend(
                    evaluate_policy(
                        request,
                        policy,
                        spent_today=spent_today,
                        spent_lifetime=spent_lifetime,
                    )
                )
            except (OSError, TypeError, ValueError, KeyError) as exc:
                findings.append(
                    _config_finding(
                        "policy",
                        "could not evaluate active policy",
                        str(exc),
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


def run_checks(
    request: Any,
    *,
    policy_path: str | None = None,
    rules_path: str | None = None,
    spent_today: float | int = 0,
    spent_lifetime: float | int = 0,
) -> dict[str, Any]:
    """Run the full deterministic pipeline and return a baseline verdict dict.

    By default the packaged policy and rules are used, so library consumers get
    the same enforcement as the CLI and web UI.
    """

    policy, rules, config_findings = load_check_config(
        policy_path=policy_path,
        rules_path=rules_path,
    )
    return run_checks_with_config(
        request,
        policy=policy,
        rules=rules,
        spent_today=spent_today,
        spent_lifetime=spent_lifetime,
        config_findings=config_findings,
    )


def validate_check_config(
    *,
    policy: dict[str, Any] | None,
    rules: list[dict[str, Any]] | None,
) -> list[dict[str, str]]:
    """Validate an in-memory policy/rules snapshot and fail closed on errors.

    This protects callers of :func:`run_checks_with_config` from bypassing the
    strict validation performed by :func:`load_check_config`.
    """

    findings: list[dict[str, str]] = []
    if policy is not None:
        try:
            validate_policy(policy)
        except (TypeError, ValueError, KeyError) as exc:
            findings.append(
                _config_finding("policy", "could not load active policy", str(exc))
            )
    if rules is not None:
        try:
            # A CompiledRules snapshot is already validated by load_rules().
            # Re-validating it as source data would reject its private compiled
            # ``regex`` member and turn every valid request into a denial.
            if not isinstance(rules, CompiledRules):
                validate_rules(rules)
        except (TypeError, ValueError, KeyError) as exc:
            findings.append(
                _config_finding("pattern", "could not load pattern rules", str(exc))
            )
    return findings
