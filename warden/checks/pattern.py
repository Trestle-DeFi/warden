"""Pattern scanning for a guard request.

Patterns are deliberately simple regular expressions loaded from a rules file so
operators own the rule set. Each rule targets one field (or ``any``) and carries
a severity and a human message. This is the "pattern scanner" building block:
deterministic, auditable, and independent of any model.

Matched text is never copied into evidence. A finding records the rule, field,
and match length instead, so detected credentials are not leaked to an
external model provider, terminal output, or audit artifacts.
"""

from __future__ import annotations

import hashlib
import json
import re
from importlib.resources import files
from typing import Any

# Fields whose string content is scanned when a rule targets "any".
_SCANNABLE_FIELDS = ("payload", "recipient", "action", "agent")
_MAX_SCAN_LENGTH = 100_000
_RULE_KEYS = frozenset({"id", "pattern", "severity", "message", "applies_to"})
_REQUIRED_RULE_KEYS = frozenset(_RULE_KEYS)


class CompiledRules(list[dict[str, Any]]):
    """Compiled rules plus a digest of the exact source document."""

    source_sha256: str = ""


def _read_rules_text(path: str | None) -> str:
    if path is None:
        return files("warden.data").joinpath("rules.json").read_text(encoding="utf-8")
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def canonical_rules_source(rules: list[dict[str, Any]]) -> str:
    """Return a stable JSON representation of compiled rule definitions."""

    return json.dumps(
        [
            {
                "id": rule.get("id", ""),
                "pattern": rule.get("pattern", ""),
                "severity": rule.get("severity", ""),
                "message": rule.get("message", ""),
                "applies_to": rule.get("applies_to", ""),
            }
            for rule in rules
        ],
        sort_keys=True,
        separators=(",", ":"),
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate rules key: {key}")
        result[key] = value
    return result


def validate_rules(rules_data: Any) -> CompiledRules:
    """Validate and compile an in-memory rules snapshot."""

    if not isinstance(rules_data, list):
        raise ValueError("rules file must contain a list of rules")
    if not rules_data:
        raise ValueError("rules file must contain at least one rule")

    compiled = CompiledRules()
    seen_ids: set[str] = set()
    for rule in rules_data:
        if not isinstance(rule, dict):
            raise ValueError("each pattern rule must be a JSON object")
        unknown = sorted(set(rule) - _RULE_KEYS)
        if unknown:
            raise ValueError(f"unknown pattern rule key(s): {', '.join(unknown)}")
        missing = sorted(_REQUIRED_RULE_KEYS - set(rule))
        if missing:
            raise ValueError(f"missing pattern rule key(s): {', '.join(missing)}")

        rule_id = rule["id"]
        pattern = rule["pattern"]
        severity = rule["severity"]
        message = rule["message"]
        applies_to = rule["applies_to"]
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("pattern rule id must be a non-empty string")
        if rule_id in seen_ids:
            raise ValueError(f"duplicate pattern rule id: {rule_id}")
        seen_ids.add(rule_id)
        if not isinstance(pattern, str) or not pattern:
            raise ValueError(f"invalid pattern rule: {rule_id} pattern must be a string")
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"invalid pattern rule: {exc}") from exc
        if severity not in {"ERROR", "WARN"}:
            raise ValueError(f"invalid rule severity: {severity!r}")
        if not isinstance(message, str) or not message.strip():
            raise ValueError(f"invalid pattern rule: {rule_id} message must be a string")
        if applies_to not in {"any", *_SCANNABLE_FIELDS}:
            raise ValueError(
                f"invalid pattern rule target: {applies_to!r}; "
                f"expected one of any, {', '.join(_SCANNABLE_FIELDS)}"
            )
        compiled.append(
            {
                "id": rule_id,
                "regex": regex,
                "pattern": pattern,
                "severity": severity,
                "message": message,
                "applies_to": applies_to,
            }
        )

    compiled.source_sha256 = hashlib.sha256(
        canonical_rules_source(compiled).encode("utf-8")
    ).hexdigest()
    return compiled


def load_rules(path: str | None) -> CompiledRules:
    """Load and strictly validate pattern rules from a JSON document.

    ``None`` selects the packaged default. A top-level list is accepted for
    compatibility, while a mapping must contain exactly the ``rules`` key.
    Unknown rule keys, duplicate ids, invalid targets and empty rule sets are
    rejected so a malformed configuration cannot silently disable scanning.
    """

    text = _read_rules_text(path)
    try:
        data = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid rules JSON: {exc.msg}") from exc

    if isinstance(data, dict):
        unknown = sorted(set(data) - {"rules"})
        if unknown:
            raise ValueError(f"unknown rules key(s): {', '.join(unknown)}")
        if "rules" not in data:
            raise ValueError("missing rules key")
        rules_data = data["rules"]
    elif isinstance(data, list):
        rules_data = data
    else:
        raise ValueError("rules file must contain a list of rules")
    return validate_rules(rules_data)


def scan_request(
    request: dict[str, Any], rules: list[dict[str, Any]]
) -> list[dict[str, str]]:
    """Return one finding per (rule, field) match without exposing match text."""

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
            if len(value) > _MAX_SCAN_LENGTH:
                findings.append(
                    {
                        "check": "pattern",
                        "severity": "ERROR",
                        "message": "pattern input exceeds maximum scan length",
                        "detail": f"rule={rule['id']} field={field} limit={_MAX_SCAN_LENGTH}",
                    }
                )
                continue
            match = rule["regex"].search(value)
            if not match:
                continue
            matched = match.group(0)
            findings.append(
                {
                    "check": "pattern",
                    "severity": rule["severity"],
                    "message": rule["message"],
                    "detail": (
                        f"rule={rule['id']} field={field} "
                        f"match_length={len(matched)}"
                    ),
                }
            )
    return findings
