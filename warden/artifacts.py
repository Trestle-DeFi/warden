"""Hardened, tamper-evident audit artifact writers and verifier.

A write is prepared in a private staging directory.  The complete set is then
published by an atomic rename into a unique run directory.  ``current`` and the
four top-level artifact names are compatibility symlinks for existing CLI
users; immutable files in the unique run directory are the authoritative
copies and are the paths returned by :func:`write_artifacts`.
"""

from __future__ import annotations

import hashlib
import html
import json
import math
import os
import re
import secrets
import shutil
import stat
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .provenance import (
    canonical_json,
    collect_sensitive_values,
    is_sensitive_key,
    redact_request,
    redact_sensitive_narratives,
    sha256_json,
)

ARTIFACT_SCHEMA_VERSION = 1
_ARTIFACT_NAMES = ("facts.json", "verdict.json", "report.md")
_MANIFEST_NAME = "manifest.json"
_EXPECTED_RUN_FILES = frozenset((*_ARTIFACT_NAMES, _MANIFEST_NAME))
_HEX_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_MARKDOWN_SPECIAL = re.compile(r"([\\`*{}\[\]()#+\-.!|~^>])")
_MARKDOWN_LINK_SPECIAL = re.compile(r"([\\`\[\]()!])")
_REMOTE_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>]+", re.IGNORECASE)


class ArtifactVerificationError(ValueError):
    """Raised when an artifact set is incomplete, inconsistent or tampered."""


def _fsync_directory(path: Path) -> None:
    """Best-effort durability barrier for a directory entry update."""

    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def _atomic_write_text(path: Path, text: str) -> None:
    """Write a file atomically with restrictive local permissions."""

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
        text=True,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary_name, 0o600)
        os.replace(temporary_name, path)
        _fsync_directory(path.parent)
    except Exception:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def _write_json(path: Path, value: Any) -> None:
    _atomic_write_text(
        path,
        json.dumps(
            value,
            indent=2,
            sort_keys=True,
            default=str,
            allow_nan=False,
        )
        + "\n",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number is not allowed: {value}")


def _load_json(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ArtifactVerificationError(f"cannot read artifact {path.name}: {exc}") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ArtifactVerificationError(f"invalid JSON in {path.name}: {exc}") from exc


def _markdown_text(value: Any) -> str:
    """Render untrusted text as inert Markdown text.

    HTML is entity-escaped and Markdown punctuation is backslash-escaped.  In
    particular, image/link syntax such as ``![alt](https://host/image)`` cannot
    become an active remote reference.
    """

    text = html.escape(str(value), quote=True).replace("\r", "").replace("\n", " ")
    text = "".join(" " if ord(char) < 32 and char != "\t" else char for char in text)
    return _MARKDOWN_SPECIAL.sub(r"\\\1", text)


def _markdown_plain(value: Any) -> str:
    """Escape Markdown syntax without altering ordinary prose punctuation.

    URLs are also replaced with a neutral marker: escaped link syntax is safe,
    but removing the remote target avoids automatic-link and image-fetch
    behavior in permissive Markdown renderers.
    """

    text = html.escape(str(value), quote=True).replace("\r", "").replace("\n", " ")
    text = "".join(" " if ord(char) < 32 and char != "\t" else char for char in text)
    text = _REMOTE_URL.sub("[remote-url-redacted]", text)
    return _MARKDOWN_LINK_SPECIAL.sub(r"\\\1", text)


def _table_cell(value: Any) -> str:
    # The pipe is escaped by _markdown_text, which is also safe inside tables.
    return _markdown_text(value).replace("|", "\\|")


def _code_block(text: str) -> list[str]:
    longest = 0
    run = 0
    for char in text:
        if char == "`":
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    fence = "`" * max(3, longest + 1)
    return [fence, "json", text, fence]


def _canonical_equal(left: Any, right: Any) -> bool:
    try:
        return canonical_json(left) == canonical_json(right)
    except (TypeError, ValueError):
        return left == right


def _require_consistent(
    facts: dict[str, Any],
    verdict: dict[str, Any],
    *,
    provenance: dict[str, Any] | None = None,
) -> None:
    """Reject contradictory facts and verdict values."""

    required = ("decision", "reason", "risk_score", "evidence")
    for name, mapping in (("facts", facts), ("verdict", verdict)):
        if not isinstance(mapping, dict):
            raise ValueError(f"{name} must be a JSON object")
        for field in required:
            if field not in mapping:
                raise ValueError(f"{name} is missing required field {field!r}")

    if facts["decision"] != verdict["decision"]:
        raise ValueError("facts and verdict decisions contradict each other")
    if facts["reason"] != verdict["reason"]:
        raise ValueError("facts and verdict reasons contradict each other")
    if facts["risk_score"] != verdict["risk_score"]:
        raise ValueError("facts and verdict risk scores contradict each other")
    if not _canonical_equal(facts["evidence"], verdict["evidence"]):
        raise ValueError("facts and verdict evidence contradict each other")

    if isinstance(facts["risk_score"], bool) or not isinstance(
        facts["risk_score"], (int, float)
    ):
        raise ValueError("risk score must be numeric")
    if not math.isfinite(float(facts["risk_score"])):
        raise ValueError("risk score must be finite")
    if not isinstance(facts["evidence"], list):
        raise ValueError("evidence must be a list")

    baseline_decision = verdict.get("baseline_decision")
    if baseline_decision is not None and baseline_decision != verdict["decision"]:
        raise ValueError("verdict decision contradicts its baseline decision")

    if "model_reason" in facts or "model_reason" in verdict:
        if facts.get("model_reason") != verdict.get("model_reason"):
            raise ValueError("facts and verdict model reasons contradict each other")

    if "baseline_reason" in verdict and facts.get("baseline_reason") != verdict.get(
        "baseline_reason"
    ):
        raise ValueError("facts and verdict baseline reasons contradict each other")

    run_info = verdict.get("_run")
    if isinstance(run_info, dict) and run_info.get("mode") == "offline":
        if facts.get("baseline_reason") != facts["reason"]:
            raise ValueError("offline baseline reason must match the verdict reason")
        if facts.get("model_reason") is not None or verdict.get("model_reason") is not None:
            raise ValueError("offline facts and verdict must not contain a model reason")


def _provenance_for(
    verdict: dict[str, Any], provenance: dict[str, Any] | None
) -> dict[str, Any]:
    embedded = verdict.get("_provenance")
    if embedded is not None and not isinstance(embedded, dict):
        raise ValueError("verdict _provenance must be a JSON object")
    if provenance is not None and not isinstance(provenance, dict):
        raise ValueError("provenance must be a JSON object")
    if provenance and embedded and not _canonical_equal(provenance, embedded):
        raise ValueError("explicit provenance contradicts verdict provenance")
    if provenance is not None:
        return dict(provenance)
    if embedded is not None:
        return dict(embedded)
    return {}


def _request_hashes(
    request: Any,
    audit_provenance: dict[str, Any],
) -> tuple[str, str | None, str | None]:
    request_hash = sha256_json(request)
    recorded_request_hash = audit_provenance.get("request_sha256")
    if recorded_request_hash is not None:
        if not isinstance(recorded_request_hash, str) or not _HEX_DIGEST.fullmatch(
            recorded_request_hash
        ):
            raise ValueError("provenance request_sha256 must be a SHA-256 hex digest")
        if recorded_request_hash != request_hash:
            raise ValueError("provenance request hash contradicts the supplied request")

    policy_hash = audit_provenance.get("policy_sha256")
    rules_hash = audit_provenance.get("rules_sha256")
    for name, digest in (("policy_sha256", policy_hash), ("rules_sha256", rules_hash)):
        if digest is not None and (
            not isinstance(digest, str) or not _HEX_DIGEST.fullmatch(digest)
        ):
            raise ValueError(f"provenance {name} must be a SHA-256 hex digest")
    return request_hash, policy_hash, rules_hash


def _render_report(facts_artifact: dict[str, Any]) -> str:
    """Build the report entirely from the persisted facts snapshot."""

    enforcement = facts_artifact.get("deterministic_enforced")
    if enforcement is True:
        enforcement_text = "yes"
    elif enforcement is False:
        enforcement_text = "no"
    else:
        enforcement_text = "N/A (offline deterministic baseline)"

    lines = [
        "# Warden audit report",
        "",
        f"- Decision: **{_markdown_text(facts_artifact.get('decision', 'UNKNOWN'))}**",
        f"- Risk score: **{_markdown_text(facts_artifact.get('risk_score', '?'))}**",
        f"- Reason: {_markdown_plain(facts_artifact.get('reason', ''))}",
        f"- Deterministic enforcement: {enforcement_text}",
    ]
    if facts_artifact.get("model_reason"):
        lines.append(
            "- Model rationale (untrusted): "
            f"{_markdown_plain(facts_artifact['model_reason'])}"
        )

    lines.extend(["", "## Request (redacted)", ""])
    request_text = json.dumps(
        facts_artifact.get("request"),
        indent=2,
        sort_keys=True,
        default=str,
        allow_nan=False,
    )
    lines.extend(_code_block(request_text))
    lines.extend(["", "## Evidence", ""])

    evidence = facts_artifact.get("evidence", [])
    if evidence:
        lines.extend(
            [
                "| Check | Severity | Message | Detail |",
                "| --- | --- | --- | --- |",
            ]
        )
        for finding in evidence:
            if not isinstance(finding, dict):
                raise ValueError("each evidence finding must be a JSON object")
            values = [
                _table_cell(finding.get("check", "")),
                _table_cell(finding.get("severity", "")),
                _markdown_plain(finding.get("message", "")),
                _markdown_plain(finding.get("detail", "")),
            ]
            lines.append("| " + " | ".join(values) + " |")
    else:
        lines.append("No findings.")

    lines.extend(["", "## Provenance", ""])
    provenance = facts_artifact.get("provenance") or {}
    if provenance:
        for key in sorted(provenance):
            lines.append(
                f"- {_markdown_text(key)}: {_markdown_plain(provenance[key])}"
            )
    else:
        lines.append("No provenance metadata was supplied.")
    lines.append("")
    return "\n".join(lines)


def _atomic_symlink(target: str, path: Path) -> None:
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    try:
        os.symlink(target, temporary)
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


@contextmanager
def _publication_lock(directory: Path) -> Iterator[None]:
    """Serialize compatibility-link publication between concurrent writers."""

    lock_path = directory / ".artifacts.lock"
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_EX)
        except (ImportError, OSError):
            # Atomic current-pointer replacement still prevents writers from
            # interleaving file contents; the lock is an additional guard.
            pass
        yield
    finally:
        try:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_UN)
        except (ImportError, OSError):
            pass
        os.close(descriptor)


def write_artifacts(
    output_dir: str | Path,
    *,
    facts: dict[str, Any],
    verdict: dict[str, Any],
    request: Any,
    provenance: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Write a complete, private and tamper-evident audit artifact set.

    ``output_dir`` is a container for immutable, uniquely named run
    directories.  For compatibility, top-level ``facts.json``, ``verdict.json``,
    ``report.md`` and ``manifest.json`` resolve through ``current`` to the most
    recently published run.

    The returned mapping contains the stable paths of the immutable run:

    ``facts``, ``verdict``, ``report`` and ``manifest``

    ``manifest.json`` is written last in the staging directory and is the
    completion marker.  The four files are published together by an atomic
    directory rename, so concurrent writers cannot create mixed artifact sets.
    """

    if not isinstance(facts, dict):
        raise ValueError("facts must be a JSON object")
    if not isinstance(verdict, dict):
        raise ValueError("verdict must be a JSON object")
    if not isinstance(request, dict):
        raise ValueError("request must be a JSON object")

    audit_provenance = _provenance_for(verdict, provenance)
    _require_consistent(facts, verdict, provenance=audit_provenance)
    request_hash, policy_hash, rules_hash = _request_hashes(request, audit_provenance)

    # One random salt is used for every sensitive value in this write.  The
    # salt is recorded in the manifest and in each redaction record, making a
    # digest reproducible when the original value is independently available.
    salt = secrets.token_bytes(32)
    sensitive_values: set[str] = set()
    for source in (request, facts, verdict, audit_provenance):
        sensitive_values.update(collect_sensitive_values(source))

    safe_request = redact_request(request, salt=salt)
    safe_facts = redact_request(facts, salt=salt)
    safe_verdict = redact_request(verdict, salt=salt)
    safe_provenance = redact_request(audit_provenance, salt=salt)
    # Value-based redaction is limited to prose.  Deterministic structure such
    # as check names, severity labels and action taxonomy must remain intact
    # even when a raw payload contains the same common token.
    safe_request = redact_sensitive_narratives(safe_request, sensitive_values)
    safe_facts = redact_sensitive_narratives(safe_facts, sensitive_values)
    safe_verdict = redact_sensitive_narratives(safe_verdict, sensitive_values)
    safe_provenance = redact_sensitive_narratives(safe_provenance, sensitive_values)

    run_id = (
        datetime.now(timezone.utc).strftime("run-%Y%m%dT%H%M%S.%fZ-")
        + uuid.uuid4().hex
    )
    facts_artifact: dict[str, Any] = {
        "artifact_schema_version": ARTIFACT_SCHEMA_VERSION,
        "run_id": run_id,
        "request": safe_request,
        "request_sha256": request_hash,
        "decision": safe_facts.get("decision"),
        "reason": safe_facts.get("reason"),
        "risk_score": safe_facts.get("risk_score"),
        "evidence": safe_facts.get("evidence", []),
        "baseline_reason": safe_facts.get(
            "baseline_reason", safe_facts.get("reason")
        ),
        "model_reason": safe_facts.get("model_reason"),
        "deterministic_enforced": safe_verdict.get("deterministic_enforced"),
        "provenance": safe_provenance,
    }

    # A request echo in an untrusted rationale must be removed consistently from
    # both JSON files before either is persisted.
    safe_verdict["reason"] = facts_artifact["reason"]
    safe_verdict["decision"] = facts_artifact["decision"]
    safe_verdict["risk_score"] = facts_artifact["risk_score"]
    safe_verdict["evidence"] = facts_artifact["evidence"]

    directory = Path(output_dir).expanduser()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    final_run = directory / run_id
    staging = Path(
        tempfile.mkdtemp(prefix=f".{run_id}.staging-", dir=directory)
    )
    os.chmod(staging, 0o700)

    published = False
    try:
        _write_json(staging / "facts.json", facts_artifact)
        _write_json(staging / "verdict.json", safe_verdict)

        report_text = _render_report(facts_artifact)
        _atomic_write_text(staging / "report.md", report_text)

        artifact_digests: dict[str, str] = {}
        for name in _ARTIFACT_NAMES:
            digest = hashlib.sha256((staging / name).read_bytes()).hexdigest()
            artifact_digests[name] = digest

        manifest = {
            "schema_version": ARTIFACT_SCHEMA_VERSION,
            "run_id": run_id,
            "artifacts": artifact_digests,
            "request_sha256": request_hash,
            "policy_sha256": policy_hash,
            "rules_sha256": rules_hash,
            "redaction": {
                "algorithm": "HMAC-SHA256",
                "salt": salt.hex(),
            },
        }
        # The manifest is deliberately last: its presence marks a complete run.
        _write_json(staging / _MANIFEST_NAME, manifest)
        _fsync_directory(staging)

        os.replace(staging, final_run)
        published = True
        _fsync_directory(directory)

        with _publication_lock(directory):
            # Compatibility links always resolve through one atomically
            # replaced pointer, avoiding a mixed set during concurrent writes.
            current = directory / "current"
            for name in (*_ARTIFACT_NAMES, _MANIFEST_NAME):
                _atomic_symlink(f"current/{name}", directory / name)
            _atomic_symlink(final_run.name, current)
        _fsync_directory(directory)
    finally:
        if not published and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    return {
        "facts": str(final_run / "facts.json"),
        "verdict": str(final_run / "verdict.json"),
        "report": str(final_run / "report.md"),
        "manifest": str(final_run / _MANIFEST_NAME),
    }


def _validate_redacted_tree(value: Any, *, expected_salt: str | None = None) -> str | None:
    """Validate redaction records and return their common salt, if present."""

    if isinstance(value, dict):
        if value.get("redacted") is True:
            algorithm = value.get("algorithm")
            salt = value.get("salt")
            digest = value.get("digest")
            if algorithm != "HMAC-SHA256":
                raise ArtifactVerificationError(
                    "redacted value does not use HMAC-SHA256"
                )
            if not isinstance(salt, str) or not _HEX_DIGEST.fullmatch(salt):
                raise ArtifactVerificationError("redacted value has an invalid salt")
            if not isinstance(digest, str) or not _HEX_DIGEST.fullmatch(digest):
                raise ArtifactVerificationError("redacted value has an invalid digest")
            compatibility_digest = value.get("sha256")
            if compatibility_digest is not None and compatibility_digest != digest:
                raise ArtifactVerificationError(
                    "redacted value has inconsistent compatibility digests"
                )
            if expected_salt is not None and salt != expected_salt:
                raise ArtifactVerificationError("redacted values use inconsistent salts")
            return salt
        salts: set[str] = set()
        for key, child in value.items():
            if is_sensitive_key(key):
                if not isinstance(child, dict) or child.get("redacted") is not True:
                    raise ArtifactVerificationError(
                        f"sensitive artifact field {key!r} was not redacted"
                    )
            child_salt = _validate_redacted_tree(
                child, expected_salt=expected_salt
            )
            if child_salt is not None:
                salts.add(child_salt)
        if len(salts) > 1:
            raise ArtifactVerificationError("redacted values use inconsistent salts")
        return next(iter(salts), None)
    if isinstance(value, list):
        salts = {
            salt
            for child in value
            if (salt := _validate_redacted_tree(child, expected_salt=expected_salt))
            is not None
        }
        if len(salts) > 1:
            raise ArtifactVerificationError("redacted values use inconsistent salts")
        return next(iter(salts), None)
    return None


def _regular_private_file(path: Path) -> None:
    try:
        mode = path.lstat().st_mode
    except OSError as exc:
        raise ArtifactVerificationError(f"cannot stat artifact {path.name}: {exc}") from exc
    if not stat.S_ISREG(mode):
        raise ArtifactVerificationError(f"artifact {path.name} is not a regular file")
    if stat.S_IMODE(mode) != 0o600:
        raise ArtifactVerificationError(
            f"artifact {path.name} must have permissions 0600"
        )


def verify_artifacts(directory: str | Path) -> dict[str, Any]:
    """Verify artifact hashes, permissions and cross-file consistency.

    ``directory`` may be an immutable run directory or an output container with
    compatibility links.  In the latter case the ``current`` pointer is
    resolved once, ensuring all checks use one coherent run.  Any missing,
    modified or contradictory file raises :class:`ArtifactVerificationError`
    (a ``ValueError`` subclass).
    """

    supplied = Path(directory).expanduser()
    if not supplied.is_dir():
        raise ArtifactVerificationError(f"artifact directory does not exist: {supplied}")

    manifest_path = supplied / _MANIFEST_NAME
    try:
        resolved_manifest = manifest_path.resolve(strict=True)
    except OSError as exc:
        raise ArtifactVerificationError(
            f"artifact set has no completion manifest: {exc}"
        ) from exc
    run_directory = resolved_manifest.parent

    expected_files = {item.name for item in run_directory.iterdir()}
    if expected_files != set(_EXPECTED_RUN_FILES):
        raise ArtifactVerificationError(
            "artifact run directory is incomplete or contains unexpected files"
        )

    for name in _EXPECTED_RUN_FILES:
        _regular_private_file(run_directory / name)

    manifest = _load_json(resolved_manifest)
    if not isinstance(manifest, dict):
        raise ArtifactVerificationError("manifest must be a JSON object")
    if manifest.get("schema_version") != ARTIFACT_SCHEMA_VERSION:
        raise ArtifactVerificationError("unsupported artifact schema version")
    if not isinstance(manifest.get("run_id"), str) or not manifest["run_id"]:
        raise ArtifactVerificationError("manifest run_id is missing or invalid")

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, dict) or set(artifacts) != set(_ARTIFACT_NAMES):
        raise ArtifactVerificationError("manifest artifact digest set is incomplete")
    for name in _ARTIFACT_NAMES:
        digest = artifacts.get(name)
        if not isinstance(digest, str) or not _HEX_DIGEST.fullmatch(digest):
            raise ArtifactVerificationError(f"manifest digest for {name} is invalid")
        actual = hashlib.sha256((run_directory / name).read_bytes()).hexdigest()
        if actual != digest:
            raise ArtifactVerificationError(f"artifact {name} failed SHA-256 verification")

    for name in ("request_sha256", "policy_sha256", "rules_sha256"):
        digest = manifest.get(name)
        if digest is not None and (
            not isinstance(digest, str) or not _HEX_DIGEST.fullmatch(digest)
        ):
            raise ArtifactVerificationError(f"manifest {name} is invalid")

    redaction = manifest.get("redaction")
    if not isinstance(redaction, dict):
        raise ArtifactVerificationError("manifest redaction metadata is missing")
    if redaction.get("algorithm") != "HMAC-SHA256":
        raise ArtifactVerificationError("manifest redaction algorithm is invalid")
    salt = redaction.get("salt")
    if not isinstance(salt, str) or not _HEX_DIGEST.fullmatch(salt):
        raise ArtifactVerificationError("manifest redaction salt is invalid")

    facts = _load_json(run_directory / "facts.json")
    verdict = _load_json(run_directory / "verdict.json")
    if not isinstance(facts, dict) or not isinstance(verdict, dict):
        raise ArtifactVerificationError("facts and verdict artifacts must be JSON objects")

    try:
        _require_consistent(facts, verdict)
    except ValueError as exc:
        raise ArtifactVerificationError(str(exc)) from exc
    if facts.get("artifact_schema_version") != ARTIFACT_SCHEMA_VERSION:
        raise ArtifactVerificationError("facts artifact schema version is invalid")
    if facts.get("run_id") != manifest.get("run_id"):
        raise ArtifactVerificationError("facts and manifest run identifiers disagree")
    if facts.get("request_sha256") != manifest.get("request_sha256"):
        raise ArtifactVerificationError("facts and manifest request hashes disagree")

    provenance = facts.get("provenance") or {}
    if not isinstance(provenance, dict):
        raise ArtifactVerificationError("facts provenance must be a JSON object")
    provenance_request_hash = provenance.get("request_sha256")
    if provenance_request_hash is not None and provenance_request_hash != manifest.get(
        "request_sha256"
    ):
        raise ArtifactVerificationError(
            "facts provenance and manifest request hashes disagree"
        )
    for name in ("policy_sha256", "rules_sha256"):
        provenance_hash = provenance.get(name)
        if provenance_hash is not None and provenance_hash != manifest.get(name):
            raise ArtifactVerificationError(
                f"facts provenance and manifest {name} values disagree"
            )

    for value in (facts, verdict):
        _validate_redacted_tree(value, expected_salt=salt)

    expected_report = _render_report(facts)
    actual_report = (run_directory / "report.md").read_text(encoding="utf-8")
    if actual_report != expected_report:
        raise ArtifactVerificationError("report is inconsistent with the facts artifact")

    return {
        "verified": True,
        "run_id": manifest["run_id"],
        "run_directory": str(run_directory),
        "manifest": str(resolved_manifest),
    }
