"""Schema validation for a guard request.

A *request* is the unit Warden inspects: one proposed action by one agent. The
schema check answers a single question before any policy or pattern logic runs:
"is this request even well-formed enough to evaluate?"

The check is intentionally dependency-free and deterministic. It returns a list
of findings; an empty list means the request is structurally valid.
"""

from __future__ import annotations

from typing import Any

# Fields every request must carry, with the Python type we expect.
REQUIRED_FIELDS: dict[str, type | tuple[type, ...]] = {
    "agent": str,
    "action": str,
    "amount": (int, float),
    "currency": str,
    "recipient": str,
    "payload": str,
}

# Booleans are ints in Python; reject them where a number is expected.
_BOOL = bool


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, _BOOL)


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

    for field, expected in REQUIRED_FIELDS.items():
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
            if not _is_number(value):
                findings.append(
                    {
                        "check": "schema",
                        "severity": "ERROR",
                        "message": "amount must be a number",
                        "detail": f"got {type(value).__name__}",
                    }
                )
            elif value <= 0:
                findings.append(
                    {
                        "check": "schema",
                        "severity": "ERROR",
                        "message": "amount must be positive",
                        "detail": f"got {value}",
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

    # Non-fatal, but worth surfacing: an empty payload or recipient.
    if isinstance(request.get("recipient"), str) and not request["recipient"].strip():
        findings.append(
            {
                "check": "schema",
                "severity": "WARN",
                "message": "recipient is empty",
                "detail": "",
            }
        )

    return findings