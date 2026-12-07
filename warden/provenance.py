"""Provenance and redaction helpers for Warden audit artifacts."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from datetime import datetime, timezone
from typing import Any

# Keys are normalized before matching.  Matching the normalized form catches
# common spellings such as ``apiKey``, ``client_secret`` and ``x-api-key``
# without maintaining an unbounded list of spelling variants.
_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "accesskey",
        "apikey",
        "auth",
        "authorization",
        "bearer",
        "body",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "encryptionkey",
        "formdata",
        "header",
        "headers",
        "mfacode",
        "onetimepassword",
        "otp",
        "passphrase",
        "passwd",
        "password",
        "payload",
        "pin",
        "privatekey",
        "recipient",
        "recipients",
        "requestbody",
        "responsebody",
        "secret",
        "secretkey",
        "secrets",
        "sessiontoken",
        "signingkey",
        "token",
        "tokens",
        "totp",
    }
)

_SENSITIVE_PREFIXES = (
    "authorization",
    "cookie",
    "credential",
    "password",
    "payload",
    "recipient",
    "secret",
)

_SENSITIVE_SUFFIXES = (
    "accesstoken",
    "apikey",
    "authorization",
    "bearertoken",
    "clientsecret",
    "cookie",
    "credential",
    "credentials",
    "encryptionkey",
    "idtoken",
    "passphrase",
    "passwd",
    "password",
    "privatekey",
    "refreshtoken",
    "secret",
    "secretkey",
    "sessiontoken",
    "signingkey",
    "token",
)

_SALT_BYTES = 32


def canonical_json(value: Any) -> str:
    """Return a stable JSON representation suitable for hashing."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
        allow_nan=True,
    )


def sha256_json(value: Any) -> str:
    """Return the SHA-256 digest of a canonical JSON representation."""

    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def normalize_key_name(key: Any) -> str:
    """Normalize a mapping key for conservative sensitive-key matching.

    Punctuation, whitespace and case are removed.  Consequently ``apiKey``,
    ``API_KEY`` and ``x-api-key`` all become comparable compact names.
    """

    text = str(key).strip()
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    return re.sub(r"[^a-z0-9]+", "", text.lower())


def _key_words(key: Any) -> list[str]:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key).strip())
    return re.findall(r"[a-z0-9]+", text.lower())


def is_sensitive_key(key: Any) -> bool:
    """Return whether a key names a payload, recipient or credential-like value.

    Matching is intentionally conservative.  It covers normalized spellings
    (``apiKey``), separator variants (``x-api-key``), and compound names such
    as ``refreshToken`` or ``clientSecret``.
    """

    normalized = normalize_key_name(key)
    if not normalized:
        return False
    if normalized in _SENSITIVE_EXACT_KEYS:
        return True
    if normalized.startswith(_SENSITIVE_PREFIXES):
        return True
    if normalized.endswith(_SENSITIVE_SUFFIXES):
        return True

    words = _key_words(key)
    word_set = set(words)
    if word_set.intersection(
        {
            "authorization",
            "cookie",
            "credential",
            "credentials",
            "password",
            "passphrase",
            "payload",
            "recipient",
            "secret",
        }
    ):
        return True
    if "api" in word_set and "key" in word_set:
        return True
    if "key" in word_set and word_set.intersection(
        {"encryption", "private", "signing", "webhook"}
    ):
        return True
    if "token" in word_set and word_set.intersection(
        {"access", "auth", "bearer", "id", "personal", "refresh", "session"}
    ):
        return True
    return "secret" in word_set and "client" in word_set


def _salt_bytes(salt: bytes | str | None) -> bytes:
    if salt is None:
        return secrets.token_bytes(_SALT_BYTES)
    if isinstance(salt, str):
        try:
            decoded = bytes.fromhex(salt)
        except ValueError as exc:
            raise ValueError("redaction salt must be hexadecimal") from exc
        if len(decoded) < 16:
            raise ValueError("redaction salt must contain at least 16 bytes")
        return decoded
    if len(salt) < 16:
        raise ValueError("redaction salt must contain at least 16 bytes")
    return salt


def new_redaction_salt() -> bytes:
    """Return a fresh random salt for one artifact write."""

    return secrets.token_bytes(_SALT_BYTES)


def _secret_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace")
    return canonical_json(value).encode("utf-8", errors="replace")


def secret_hmac_sha256(value: Any, salt: bytes | str) -> str:
    """Return a salted HMAC-SHA256 digest for a sensitive value.

    The salt is intentionally retained with each redacted value.  Callers can
    therefore verify a digest when they possess the original value, without
    the artifact ever containing that value in plaintext.
    """

    key = _salt_bytes(salt)
    return hmac.new(key, _secret_bytes(value), hashlib.sha256).hexdigest()


def _redact_value(value: Any, salt: bytes) -> dict[str, Any]:
    raw = _secret_bytes(value)
    digest = hmac.new(salt, raw, hashlib.sha256).hexdigest()
    if isinstance(value, str):
        length = len(value)
    else:
        length = len(raw)
    return {
        "redacted": True,
        "algorithm": "HMAC-SHA256",
        "salt": salt.hex(),
        "digest": digest,
        "hmac_sha256": digest,
        # Compatibility alias.  This is explicitly a salted HMAC, not an
        # unsalted SHA-256 digest; ``algorithm`` and ``salt`` disambiguate it.
        "sha256": digest,
        "length": length,
        "value_type": type(value).__name__,
    }


def redact_request(
    value: Any,
    *,
    key: str = "",
    salt: bytes | str | None = None,
    _shared_salt: bytes | None = None,
) -> Any:
    # ``_shared_salt`` is an internal recursion detail.  A caller-provided salt
    # is shared across the whole recursive tree.
    """Return an audit-safe, recursively redacted snapshot.

    Payloads, recipients and common credential fields are replaced by length
    and salted HMAC-SHA256 metadata.  Nested mappings and sequences are handled
    recursively, and the same ``salt`` may be supplied to redact several values
    as one write.
    """

    salt_value = _shared_salt if _shared_salt is not None else _salt_bytes(salt)

    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for child_key, child_value in value.items():
            if is_sensitive_key(child_key):
                result[child_key] = _redact_value(child_value, salt_value)
            else:
                result[child_key] = redact_request(
                    child_value,
                    key=str(child_key),
                    _shared_salt=salt_value,
                )
        return result
    if isinstance(value, list):
        return [
            redact_request(item, key=key, _shared_salt=salt_value) for item in value
        ]
    if isinstance(value, tuple):
        return [
            redact_request(item, key=key, _shared_salt=salt_value) for item in value
        ]
    if isinstance(value, set):
        return [
            redact_request(item, key=key, _shared_salt=salt_value)
            for item in sorted(value, key=lambda item: repr(item))
        ]
    if isinstance(value, bytes):
        # JSON has no bytes type; serializing their repr would expose the raw
        # value, so bytes are always represented as redacted metadata.
        return _redact_value(value, salt_value)
    if isinstance(value, str) and is_sensitive_key(key):
        return _redact_value(value, salt_value)
    return value


def collect_sensitive_values(value: Any) -> frozenset[str]:
    """Collect plaintext leaf values governed by sensitive keys.

    This is used to remove a secret if an untrusted rationale or evidence
    detail echoes it under a non-sensitive field.
    """

    found: set[str] = set()

    def collect_from_sensitive(item: Any) -> None:
        if isinstance(item, str):
            if item:
                found.add(item)
        elif isinstance(item, bytes):
            try:
                decoded = item.decode("utf-8", errors="replace")
            except Exception:  # pragma: no cover - defensive only
                decoded = ""
            if decoded:
                found.add(decoded)
        elif isinstance(item, dict):
            for child in item.values():
                collect_from_sensitive(child)
        elif isinstance(item, (list, tuple, set)):
            for child in item:
                collect_from_sensitive(child)

    def walk(item: Any) -> None:
        if isinstance(item, dict):
            for child_key, child in item.items():
                if is_sensitive_key(child_key):
                    collect_from_sensitive(child)
                else:
                    walk(child)
        elif isinstance(item, (list, tuple, set)):
            for child in item:
                walk(child)

    walk(value)
    return frozenset(found)


# These fields carry prose which may quote untrusted request data.  They are
# the only strings rewritten by the secondary, value-based redaction pass.
# Structural fields (for example ``check``, ``severity`` and ``action``) are
# deliberately excluded so a common payload token cannot alter deterministic
# artifact metadata.
_NARRATIVE_FIELD_NAMES = frozenset(
    {
        "reason",
        "baselinereason",
        "modelreason",
        "message",
        "detail",
    }
)


def _redact_sensitive_strings(
    value: Any,
    sensitive_values: frozenset[str] | set[str],
    *,
    narrative_fields_only: bool,
) -> Any:
    if not sensitive_values:
        return value
    ordered = sorted(
        (item for item in sensitive_values if item),
        key=lambda item: (-len(item), item),
    )

    def scrub_string(text: str) -> str:
        for secret in ordered:
            if secret in text:
                text = text.replace(secret, "[REDACTED]")
        return text

    if narrative_fields_only and isinstance(value, str):
        return scrub_string(value)

    def scrub(item: Any, *, narrative: bool = False) -> Any:
        if isinstance(item, dict):
            # Redaction metadata must not be rewritten (a short secret could
            # otherwise corrupt a hexadecimal digest).
            if item.get("redacted") is True:
                return item
            result: dict[Any, Any] = {}
            for key, child in item.items():
                if narrative_fields_only:
                    child_is_narrative = (
                        narrative or normalize_key_name(key) in _NARRATIVE_FIELD_NAMES
                    )
                else:
                    child_is_narrative = True
                result[key] = scrub(child, narrative=child_is_narrative)
            return result
        if isinstance(item, list):
            return [scrub(child, narrative=narrative) for child in item]
        if isinstance(item, tuple):
            return [scrub(child, narrative=narrative) for child in item]
        if isinstance(item, str) and (narrative or not narrative_fields_only):
            return scrub_string(item)
        return item

    return scrub(value)


def redact_sensitive_strings(value: Any, sensitive_values: frozenset[str] | set[str]) -> Any:
    """Remove known sensitive plaintext from arbitrary persisted strings."""

    return _redact_sensitive_strings(
        value,
        sensitive_values,
        narrative_fields_only=False,
    )


def redact_sensitive_narratives(
    value: Any,
    sensitive_values: frozenset[str] | set[str],
) -> Any:
    """Remove known sensitive plaintext from narrative/detail strings.

    Sensitive request containers and credential fields are already replaced by
    :func:`redact_request`.  This secondary pass removes those exact plaintext
    values when they are echoed in rationale or evidence prose.

    The pass is intentionally scoped to narrative fields.  Structural values
    such as check names, severity labels, decisions and action taxonomy remain
    byte-for-byte unchanged even when they happen to equal a common token from
    a raw payload.
    """

    return _redact_sensitive_strings(
        value,
        sensitive_values,
        narrative_fields_only=True,
    )


def utc_timestamp() -> str:
    """Return an RFC 3339 UTC timestamp."""

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def build_provenance(
    *,
    request: Any,
    policy: dict[str, Any] | None,
    rules: Any,
    spent_today: Any,
    spent_lifetime: Any,
    session_id: str | None = None,
    baseline_reason: str | None = None,
    model_reason: str | None = None,
    attempt: int | None = None,
    tool_proof: dict[str, Any] | None = None,
    model_id: str | None = None,
    provider: str | None = None,
) -> dict[str, Any]:
    """Build a compact provenance record for an audit artifact."""

    rules_digest = getattr(rules, "source_sha256", None)
    if not rules_digest:
        rules_digest = sha256_json(rules)
    return {
        "created_at": utc_timestamp(),
        "request_sha256": sha256_json(request),
        "policy_sha256": sha256_json(policy) if policy is not None else None,
        "rules_sha256": rules_digest,
        "spent_today": str(spent_today),
        "spent_lifetime": str(spent_lifetime),
        "session_id": session_id,
        "baseline_reason": baseline_reason,
        "model_reason": model_reason,
        "attempt": attempt,
        "tool_proof": tool_proof or {},
        # The provider model id is recorded separately from the run metadata:
        # OpenMinion 0.1.25 writes a fixed "brain-orchestrator" placeholder
        # into ``metadata["model"]``, which does not identify the model that
        # actually served the turn.
        "model_id": model_id,
        "provider": provider,
    }
