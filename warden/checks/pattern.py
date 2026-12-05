"""Pattern scanning for a guard request.

Patterns are deliberately simple regular expressions loaded from a rules file so
operators own the rule set. Each rule targets one field (or ``any``) and carries
a severity and a human message. This is the "pattern scanner" building block:
deterministic, auditable, and independent of any model.
"""

from __future__ import annotations

import re
from typing import Any

# Fields whose string content is scanned when a rule targets "any".
_SCANNABLE_FIELDS = ("payload", "recipient", "action", "agent")


def load_rules(path: str) -> list[dict[str, Any]]:
    """Load compiled pattern rules from a JSON file.

    Expected shape::

        {"rules": [{"id": "eval", "pattern": "eval\\\\(",
                     "severity": "ERROR", "message": "...",
                     "applies_to": "any"}, ...]}
    """

    import json

    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)

    rules = data.get("rules", data if isinstance(data, list) else [])
    compiled: list[dict[str, Any]] = []
    for rule in rules:
        compiled.append(
            {
                "id": str(rule.get("id", "rule")),
                "regex": re.compile(rule["pattern"], re.IGNORECASE),
                "severity": str(rule.get("severity", "WARN")).upper(),
                "message": str(rule.get("message", "pattern matched")),
                "applies_to": str(rule.get("applies_to", "any")),
            }
        )
    return compiled


def scan_request(
    request: dict[str, Any], rules: list[dict[str, Any]]
) -> list[dict[str, str]]:
    """Return one finding per (rule, field) match."""

    findings: list[dict[str, str]] = []
    for rule in rules:
        targets = (
            _SCANNABLE_FIELDS
            if rule["applies_to"] == "any"
            else (rule["applies_to"],)
        )
        for field in targets:
            value = request.get(field)
            if not isinstance(value, str):
                continue
            match = rule["regex"].search(value)
            if not match:
                continue
            findings.append(
                {
                    "check": "pattern",
                    "severity": rule["severity"],
                    "message": rule["message"],
                    "detail": f"rule={rule['id']} field={field} match={match.group(0)!r}",
                }
            )
    return findings