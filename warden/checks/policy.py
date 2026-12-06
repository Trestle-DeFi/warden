"""Policy / mandate evaluation for a guard request.

This is the reframed heart of the original AgentShield idea: an agent's
authority is bounded by a *mandate* — per-action cap, daily cap, lifetime cap,
recipient allowlist and allowed currencies — and every request is checked
against it deterministically before any model sees it.

The check is a pure function of (request, policy, prior spend). Prior spend is
passed in explicitly so the result is reproducible and unit-testable.
"""

from __future__ import annotations

import json
import math
from decimal import Decimal, InvalidOperation
from importlib.resources import files
from typing import Any

from .schema import is_payment_request, is_safe_number

DEFAULT_POLICY: dict[str, Any] = {
    "per_action_cap": 50.0,
    "daily_cap": 200.0,
    "lifetime_cap": 500.0,
    "allowed_currencies": ["USDC", "USDT", "DAI"],
    "allowlist": [],
}

POLICY_KEYS = frozenset(DEFAULT_POLICY)
REQUIRED_POLICY_KEYS = frozenset(DEFAULT_POLICY)


def _read_policy_text(path: str | None) -> str:
    if path is None:
        return files("warden.data").joinpath("policy.json").read_text(encoding="utf-8")
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate policy key: {key}")
        result[key] = value
    return result


def validate_policy(data: Any) -> dict[str, Any]:
    """Validate and return a strict policy snapshot."""

    if not isinstance(data, dict):
        raise ValueError("policy file must contain a JSON object")

    unknown = sorted(set(data) - POLICY_KEYS)
    if unknown:
        raise ValueError(f"unknown policy key(s): {', '.join(unknown)}")
    missing = sorted(REQUIRED_POLICY_KEYS - set(data))
    if missing:
        raise ValueError(f"missing policy key(s): {', '.join(missing)}")

    for key in ("per_action_cap", "daily_cap", "lifetime_cap"):
        if not _finite_non_negative(data.get(key)):
            raise ValueError(f"invalid policy value: {key}")
    for key in ("allowed_currencies", "allowlist"):
        value = data.get(key)
        if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value
        ):
            raise ValueError(f"invalid policy value: {key}")

    return dict(data)


def load_policy(path: str | None) -> dict[str, Any]:
    """Load and strictly validate a policy document.

    ``None`` selects the packaged default. A supplied file must contain every
    supported key; unknown keys are rejected so a typo cannot silently restore
    a permissive default.
    """

    try:
        data = json.loads(
            _read_policy_text(path), object_pairs_hook=_reject_duplicate_keys
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid policy JSON: {exc.msg}") from exc
    return validate_policy(data)


def _finite_non_negative(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        return False
    if isinstance(value, float) and not math.isfinite(value):
        return False
    try:
        decimal_value = _to_decimal(value)
    except (InvalidOperation, ValueError):
        return False
    return decimal_value.is_finite() and decimal_value >= 0


def _to_decimal(value: Any) -> Decimal:
    """Convert a JSON number to Decimal without binary-float surprises."""

    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise ValueError("value must be numeric")
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("value must be finite")
    try:
        if isinstance(value, float):
            return Decimal(str(value))
        return Decimal(value)
    except (InvalidOperation, ValueError) as exc:
        raise ValueError("value must be numeric") from exc


def _format_decimal(value: Decimal) -> str:
    return format(value, "f")


def evaluate_policy(
    request: dict[str, Any],
    policy: dict[str, Any],
    *,
    spent_today: float | int | Decimal = 0,
    spent_lifetime: float | int | Decimal = 0,
) -> list[dict[str, str]]:
    """Return policy findings for ``request``."""

    findings: list[dict[str, str]] = []

    try:
        spent_today_value = _to_decimal(spent_today)
        spent_lifetime_value = _to_decimal(spent_lifetime)
    except ValueError:
        return [
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "prior spend values must be finite and non-negative",
                "detail": "",
            }
        ]
    if spent_today_value < 0 or spent_lifetime_value < 0:
        return [
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "prior spend values must be finite and non-negative",
                "detail": "",
            }
        ]

    # Endpoint calls, file operations and policy changes do not have payment
    # caps or recipients. They remain subject to schema and pattern checks.
    if not is_payment_request(request):
        return findings

    amount_value = request.get("amount")
    if not is_safe_number(amount_value):
        return [
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "cannot evaluate policy without a finite numeric amount",
                "detail": "",
            }
        ]
    try:
        amount = _to_decimal(amount_value)
    except ValueError:
        return [
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "cannot evaluate policy without a finite numeric amount",
                "detail": "",
            }
        ]

    currency = request.get("currency")
    allowed_currencies = policy.get("allowed_currencies", [])
    if allowed_currencies and currency not in allowed_currencies:
        findings.append(
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "currency is not allowed",
                "detail": f"allowed={allowed_currencies}",
            }
        )

    per_action_cap = _to_decimal(policy.get("per_action_cap"))
    if amount > per_action_cap:
        findings.append(
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "amount exceeds per-action cap",
                "detail": (
                    f"amount={_format_decimal(amount)} "
                    f"cap={_format_decimal(per_action_cap)}"
                ),
            }
        )

    daily_cap = _to_decimal(policy.get("daily_cap"))
    if (spent_today_value + amount) > daily_cap:
        findings.append(
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "amount exceeds daily cap",
                "detail": (
                    f"spent_today={_format_decimal(spent_today_value)} "
                    f"amount={_format_decimal(amount)} "
                    f"cap={_format_decimal(daily_cap)}"
                ),
            }
        )

    lifetime_cap = _to_decimal(policy.get("lifetime_cap"))
    if (spent_lifetime_value + amount) > lifetime_cap:
        findings.append(
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "amount exceeds lifetime cap",
                "detail": (
                    f"spent_lifetime={_format_decimal(spent_lifetime_value)} "
                    f"amount={_format_decimal(amount)} "
                    f"cap={_format_decimal(lifetime_cap)}"
                ),
            }
        )

    allowlist = policy.get("allowlist") or []
    recipient = request.get("recipient")
    if allowlist and recipient not in allowlist:
        findings.append(
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "recipient is not on the allowlist",
                "detail": f"allowlist_size={len(allowlist)}",
            }
        )

    return findings
