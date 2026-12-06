"""Schema validation for a guard request.

A *request* is the unit Warden inspects: one proposed action by one agent. The
schema check answers a single question before any policy or pattern logic runs:
"is this request even well-formed enough to evaluate?"

The check is intentionally dependency-free and deterministic. It returns a list
of findings; an empty list means the request is structurally valid.
"""

from __future__ import annotations

import math
from typing import Any

# Every request identifies the actor, action, and content being proposed.
REQUIRED_FIELDS: dict[str, type | tuple[type, ...]] = {
    "agent": str,
    "action": str,
    "payload": str,
}

# Payment actions require amount/currency/recipient. The action taxonomy is
# explicit so near-miss names (for example "wire_transfer") cannot silently
# bypass payment checks.
PAYMENT_ACTIONS = frozenset(
    {
        "payment",
        "purchase",
        "payout",
        "transfer",
        "x402_payment",
    }
)

# Generic actions are supported for endpoint calls, file operations and policy
# changes. This is an exact, server-owned taxonomy: callers cannot relabel a
# payment as an arbitrary generic action to bypass payment checks.
GENERIC_ACTIONS = frozenset(
    {
        "endpoint_call",
        "file_operation",
        "policy_change",
    }
)

PAYMENT_FIELDS: dict[str, type | tuple[type, ...]] = {
    "amount": (int, float),
    "currency": str,
    "recipient": str,
}

# JSON numbers consumed by both Python and the browser demo must fit exactly in
# IEEE-754's safe-integer range. Larger integers are rejected rather than
# silently rounded on one side of the parity boundary.
MAX_SAFE_INTEGER = 2**53 - 1


def normalize_action(action: Any) -> str:
    """Return a stable, case-insensitive action name."""

    return action.strip().lower() if isinstance(action, str) else ""


def is_payment_request(request: Any) -> bool:
    """Return whether a request should be evaluated as a payment."""

    if not isinstance(request, dict):
        return False
    return normalize_action(request.get("action")) in PAYMENT_ACTIONS


def is_generic_request(request: Any) -> bool:
    """Return whether a request uses a supported non-payment action."""

    if not isinstance(request, dict):
        return False
    return normalize_action(request.get("action")) in GENERIC_ACTIONS


def is_safe_number(value: Any) -> bool:
    """Return whether a number is finite and exactly representable in JSON/JS.

    Python integers are arbitrary precision, while JavaScript parses JSON
    numbers as IEEE-754 doubles. Rejecting unsafe integral values keeps the
    deterministic Python and browser implementations in agreement.
    """

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, float):
        if not math.isfinite(value):
            return False
        if value.is_integer() and abs(value) > MAX_SAFE_INTEGER:
            return False
        return True
    return abs(value) <= MAX_SAFE_INTEGER


# Backward-compatible private alias for callers within the package.
_is_safe_number = is_safe_number


def validate_request(request: Any) -> list[dict[str, str]]:
    """Return schema findings for ``request`` (a parsed JSON object)."""

    findings: list[dict[str, str]] = []

    if not isinstance(request, dict):
        return [
            {
                "check": "schema",
                "severity": "ERROR",
                "message": "request must be a JSON object",
                "detail": f"got {type(request).__name__}",
            }
        ]

    fields = dict(REQUIRED_FIELDS)
    action = normalize_action(request.get("action"))
    payment_request = action in PAYMENT_ACTIONS
    generic_request = action in GENERIC_ACTIONS
    if payment_request:
        fields.update(PAYMENT_FIELDS)

    for field, expected in fields.items():
        if field not in request:
            findings.append(
                {
                    "check": "schema",
                    "severity": "ERROR",
                    "message": f"missing required field: {field}",
                    "detail": "",
                }
            )
            continue
        value = request[field]
        if field == "amount":
            if not _is_safe_number(value):
                findings.append(
                    {
                        "check": "schema",
                        "severity": "ERROR",
                        "message": "amount must be a finite, safe JSON number",
                        "detail": f"got {type(value).__name__}",
                    }
                )
            elif value <= 0:
                findings.append(
                    {
                        "check": "schema",
                        "severity": "ERROR",
                        "message": "amount must be positive",
                        "detail": "",
                    }
                )
        elif not isinstance(value, expected):
            findings.append(
                {
                    "check": "schema",
                    "severity": "ERROR",
                    "message": f"{field} must be {getattr(expected, '__name__', expected)}",
                    "detail": f"got {type(value).__name__}",
                }
            )

    action_value = request.get("action")
    if isinstance(action_value, str):
        if not action_value.strip():
            findings.append(
                {
                    "check": "schema",
                    "severity": "ERROR",
                    "message": "action must not be empty",
                    "detail": "",
                }
            )
        elif not payment_request and not generic_request:
            findings.append(
                {
                    "check": "schema",
                    "severity": "ERROR",
                    "message": "unsupported action type",
                    "detail": (
                        "expected a payment action or one of "
                        + ", ".join(sorted(GENERIC_ACTIONS))
                    ),
                }
            )
    elif "action" in request:
        # The type error above already records the invalid action type.
        pass

    if generic_request:
        unexpected = sorted(set(PAYMENT_FIELDS).intersection(request))
        if unexpected:
            findings.append(
                {
                    "check": "schema",
                    "severity": "ERROR",
                    "message": "payment fields are not valid for a generic action",
                    "detail": ", ".join(unexpected),
                }
            )

    # Requests use a closed top-level schema. Unknown fields are rejected rather
    # than ignored, so content cannot be hidden outside schema/policy review.
    allowed_fields = set(fields)
    unknown_fields = sorted(set(request) - allowed_fields)
    if unknown_fields:
        findings.append(
            {
                "check": "schema",
                "severity": "ERROR",
                "message": "unsupported request field(s)",
                "detail": ", ".join(unknown_fields),
            }
        )

    # Non-fatal, but worth surfacing: an empty payload or recipient.
    if isinstance(request.get("payload"), str) and not request["payload"].strip():
        findings.append(
            {
                "check": "schema",
                "severity": "ERROR",
                "message": "payload is empty",
                "detail": "",
            }
        )
    if isinstance(request.get("recipient"), str) and not request["recipient"].strip():
        findings.append(
            {
                "check": "schema",
                "severity": "ERROR",
                "message": "recipient is empty",
                "detail": "",
            }
        )
    if isinstance(request.get("currency"), str) and not request["currency"].strip():
        findings.append(
            {
                "check": "schema",
                "severity": "ERROR",
                "message": "currency is empty",
                "detail": "",
            }
        )

    return findings
