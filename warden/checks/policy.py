"""Policy / mandate evaluation for a guard request.

This is the reframed heart of the original AgentShield idea: an agent's
authority is bounded by a *mandate* — per-action cap, daily cap, lifetime cap,
recipient allowlist and allowed currencies — and every request is checked
against it deterministically before any model sees it.

The check is a pure function of (request, policy, prior spend). Prior spend is
passed in explicitly so the result is reproducible and unit-testable.
"""

from __future__ import annotations

from typing import Any

DEFAULT_POLICY: dict[str, Any] = {
    "per_action_cap": 50.0,
    "daily_cap": 200.0,
    "lifetime_cap": 500.0,
    "allowed_currencies": ["USDC", "USDT", "DAI"],
    "allowlist": [],
}


def load_policy(path: str | None) -> dict[str, Any]:
    """Load a policy file, merged over :data:`DEFAULT_POLICY`."""

    if not path:
        return dict(DEFAULT_POLICY)
    import json

    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    merged = dict(DEFAULT_POLICY)
    merged.update(data)
    return merged


def evaluate_policy(
    request: dict[str, Any],
    policy: dict[str, Any],
    *,
    spent_today: float = 0.0,
    spent_lifetime: float = 0.0,
) -> list[dict[str, str]]:
    """Return policy findings for ``request``."""

    findings: list[dict[str, str]] = []

    amount = request.get("amount")
    if not isinstance(amount, (int, float)) or isinstance(amount, bool):
        return [
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "cannot evaluate policy without a numeric amount",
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
                "message": f"currency {currency!r} is not allowed",
                "detail": f"allowed={allowed_currencies}",
            }
        )

    per_action_cap = policy.get("per_action_cap")
    if per_action_cap is not None and amount > per_action_cap:
        findings.append(
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "amount exceeds per-action cap",
                "detail": f"amount={amount} cap={per_action_cap}",
            }
        )

    daily_cap = policy.get("daily_cap")
    if daily_cap is not None and (spent_today + amount) > daily_cap:
        findings.append(
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "amount exceeds daily cap",
                "detail": f"spent_today={spent_today} amount={amount} cap={daily_cap}",
            }
        )

    lifetime_cap = policy.get("lifetime_cap")
    if lifetime_cap is not None and (spent_lifetime + amount) > lifetime_cap:
        findings.append(
            {
                "check": "policy",
                "severity": "ERROR",
                "message": "amount exceeds lifetime cap",
                "detail": f"spent_lifetime={spent_lifetime} amount={amount} cap={lifetime_cap}",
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
                "detail": f"recipient={recipient!r} allowlist_size={len(allowlist)}",
            }
        )

    return findings