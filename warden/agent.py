"""OpenMinion 0.1 agent layer for Warden.

This module is the *only* place that imports OpenMinion and pydantic. It is
imported lazily by the runner so the deterministic offline path stays
dependency-free.

Building blocks exercised here:

* **Tools** — deterministic checks are exposed as read-only tools.
* **Tool-calling** — the first tool call is forced and then verified.
* **Structured output** — the model must return a validated ``Verdict``.
* **Sessions** — one ``session_id`` per review.
* **Run inspection** — ``result.metadata`` is harvested into the quirk log.
* **Schema / retry behavior** — invalid output is logged and retried once.

The model may explain a deterministic verdict, but it cannot weaken it. The
authoritative baseline is computed independently and enforced after the model
response.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from contextvars import ContextVar
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, field_validator

from openminion import Agent, AgentOutputValidationError, tool

from .checks import load_check_config, run_checks_with_config
from .provenance import build_provenance

# Fields harvested from result.metadata for the run-inspection evidence.
_INSPECT_FIELDS = (
    "tool_calls_count",
    "tool_execution_count",
    "tool_verified",
    "llm_calls_count",
    "run_id",
    "request_id",
    "session_id",
    "provider",
    "model",
    "respond_kind",
    "finish_reason",
    "turn_duration_ms",
    "tool_loop_termination_reason",
    "tool_loop_max_steps",
    "inference_steps",
    "execution_id",
    "thread_id",
    "run_state",
)


class Decision(StrEnum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    ESCALATE = "ESCALATE"


class Severity(StrEnum):
    ERROR = "ERROR"
    WARN = "WARN"
    INFO = "INFO"


class Evidence(BaseModel):
    check: str
    severity: Severity
    message: str
    detail: str = ""


class Verdict(BaseModel):
    """Structured verdict the model must return."""

    decision: Decision = Field(description="ALLOW, DENY or ESCALATE")
    reason: str = Field(description="one-sentence justification grounded in evidence")
    risk_score: int = Field(ge=0, le=100)
    evidence: list[Evidence] = Field(default_factory=list)
    agent: str | None = None
    action: str | None = None

    @field_validator("reason")
    @classmethod
    def reason_must_not_be_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("reason must not be empty")
        return value


class AgentReviewError(RuntimeError):
    """Base error for a model-backed review that cannot return a verdict.

    ``baseline`` is retained so CLI and UI callers can fail closed without
    weakening a deterministic ``DENY`` into an ``ALLOW``.
    """

    def __init__(self, message: str, *, baseline: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.baseline = baseline


class AgentIntegrityError(AgentReviewError):
    """Raised when an agent run cannot be proven to have used the evidence."""


def _current_context() -> dict[str, Any]:
    context = _bound_context.get()
    if context is None:
        raise RuntimeError("Warden evidence tool called without a bound review")
    return context


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        default=str,
        allow_nan=True,
    )


def _baseline_digest(baseline: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(baseline).encode("utf-8")).hexdigest()


def _text_digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


@tool(name="run_all_checks", min_scope="READ_ONLY", idempotent=True)
def run_all_checks() -> str:
    """Return the bound deterministic baseline evidence as JSON.

    The request, active policy, and rules are bound to this review. The model
    cannot supply filesystem paths or substitute another request. A successful
    call also records proof used by the post-run integrity gate.
    """

    context = _current_context()
    baseline = context["baseline"]
    serialized = _canonical_json(baseline)
    proof = context.get("proof")
    if not isinstance(proof, dict):
        raise RuntimeError("Warden evidence proof is not initialized")
    proof.update(
        {
            "run_all_checks_ok": True,
            "baseline_sha256": _baseline_digest(baseline),
            "tool_name": "run_all_checks",
        }
    )
    return serialized


@tool(name="describe_policy", min_scope="READ_ONLY", idempotent=True)
def describe_policy() -> str:
    """Return the bound active policy (caps, allowlist, currencies) as JSON."""

    context = _current_context()
    return _canonical_json(context.get("policy") or {})


# OpenMinion tool functions are module-level, so the runner binds the current
# review in a ContextVar immediately before constructing an Agent. ContextVars
# keep concurrent web-UI reviews isolated from one another.
_bound_context: ContextVar[dict[str, Any] | None] = ContextVar(
    "warden_bound_context", default=None
)


def _harvest_metadata(quirklog: Any, metadata: dict[str, Any]) -> dict[str, Any]:
    captured = {field: metadata.get(field) for field in _INSPECT_FIELDS}
    quirklog.record(
        "run_inspection",
        "harvested run/session metadata from result.metadata",
        **{k: v for k, v in captured.items() if v is not None},
    )
    return captured


def _tool_calls_count(metadata: dict[str, Any]) -> int:
    value = metadata.get("tool_calls_count", 0)
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _tool_results(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    raw = metadata.get("tool_results")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AgentIntegrityError(
                "agent metadata contained invalid tool_results JSON"
            ) from exc
    if not isinstance(raw, list):
        raise AgentIntegrityError(
            "agent metadata did not include verifiable tool_results"
        )
    return [item for item in raw if isinstance(item, dict)]


def _tool_result_content(entry: dict[str, Any]) -> str:
    """Return a tool result's textual output across OpenMinion payload shapes.

    OpenMinion 0.1.25 normally exposes the function result in ``content`` and
    keeps structured execution metadata in ``data``.  Some providers and
    runtime profiles instead place the function result in ``data`` (for example
    as ``data.content`` or ``data.output``).  Accept those representations for
    verification, but always compare the exact canonical baseline digest.
    """

    content = entry.get("content")
    if isinstance(content, str):
        return content
    data = entry.get("data")
    if isinstance(data, dict):
        for key in ("content", "output", "result"):
            candidate = data.get(key)
            if isinstance(candidate, str):
                return candidate
    return ""


def _verify_evidence_tool(
    metadata: dict[str, Any],
    proof: dict[str, Any],
    baseline: dict[str, Any],
) -> dict[str, Any]:
    """Verify that the bound deterministic evidence tool actually succeeded."""

    if _tool_calls_count(metadata) < 1:
        raise AgentIntegrityError(
            "agent did not call the deterministic evidence tool; verdict rejected",
            baseline=baseline,
        )
    if proof.get("run_all_checks_ok") is not True:
        raise AgentIntegrityError(
            "agent did not execute the bound deterministic evidence tool; verdict rejected",
            baseline=baseline,
        )
    expected_digest = _baseline_digest(baseline)
    if proof.get("baseline_sha256") != expected_digest:
        raise AgentIntegrityError(
            "agent evidence proof did not match the deterministic baseline; verdict rejected",
            baseline=baseline,
        )

    matching: list[dict[str, Any]] = []
    for entry in _tool_results(metadata):
        names = {
            str(entry.get("tool_name") or ""),
            str(entry.get("name") or ""),
            str(entry.get("model_tool_name") or ""),
        }
        if "run_all_checks" in names:
            matching.append(entry)
    if not matching:
        raise AgentIntegrityError(
            "agent tool results did not contain run_all_checks; verdict rejected",
            baseline=baseline,
        )
    successful = [entry for entry in matching if entry.get("ok") is True]
    if not successful:
        raise AgentIntegrityError(
            "agent run_all_checks tool call was not successful; verdict rejected",
            baseline=baseline,
        )

    # The runtime metadata must carry the exact deterministic evidence returned
    # by the bound tool. This prevents a successful call to another tool from
    # satisfying the proof gate.
    content_digests = sorted(
        {_text_digest(_tool_result_content(entry)) for entry in successful}
    )
    if expected_digest not in content_digests:
        raise AgentIntegrityError(
            "agent run_all_checks output did not match the deterministic baseline; verdict rejected",
            baseline=baseline,
        )

    return {
        "run_all_checks_ok": True,
        "baseline_sha256": expected_digest,
        "tool_name": "run_all_checks",
        "tool_calls_count": _tool_calls_count(metadata),
        "successful_run_all_checks_results": len(successful),
    }


def _enforce_baseline(
    baseline: dict[str, Any],
    model_verdict: dict[str, Any],
    metadata: dict[str, Any],
    proof: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Fail closed and prevent the model from weakening deterministic findings."""

    tool_proof = _verify_evidence_tool(metadata, proof, baseline)
    baseline_decision = Decision(baseline["decision"])
    model_decision = Decision(model_verdict["decision"])
    if baseline_decision != model_decision:
        raise AgentIntegrityError(
            "agent decision conflicts with deterministic baseline "
            f"({model_decision.value} != {baseline_decision.value}); verdict rejected",
            baseline=baseline,
        )

    # The model's rationale is useful, but baseline decision, evidence, score
    # and reason remain authoritative so the model cannot omit or fabricate
    # deterministic facts.
    enforced = dict(baseline)
    enforced["reason"] = baseline["reason"]
    enforced["evidence"] = baseline["evidence"]
    enforced["risk_score"] = baseline["risk_score"]
    enforced["agent"] = baseline.get("agent")
    enforced["action"] = baseline.get("action")
    enforced["baseline"] = False
    enforced["model_reason"] = model_verdict["reason"]
    enforced["model_decision"] = model_decision.value
    enforced["baseline_decision"] = baseline_decision.value
    enforced["deterministic_enforced"] = True
    enforced["tool_evidence_verified"] = True
    return enforced, tool_proof


def _build_agent(
    *,
    config_path: str | None,
    agent_id: str | None,
    instructions: str,
    session_id: str,
) -> Agent:
    return Agent(
        config_path=config_path,
        agent_id=agent_id,
        instructions=instructions,
        tools=[run_all_checks, describe_policy],
        forced_tools=["run_all_checks"],
        output_type=Verdict,
        session_id=session_id,
    )


def _safe_exception_type(exc: BaseException) -> str:
    """Return a bounded exception type without provider-supplied messages."""

    candidate = exc
    seen: set[int] = set()
    while id(candidate) not in seen:
        seen.add(id(candidate))
        cause = candidate.__cause__
        if cause is None:
            break
        candidate = cause
    sanitized = re.sub(r"[^A-Za-z0-9_.-]", "_", type(candidate).__name__)[:80]
    return sanitized or "Exception"


def _close_agent(agent: Agent | None, quirklog: Any) -> None:
    if agent is None:
        return
    try:
        agent.close()
    except Exception as exc:  # noqa: BLE001
        quirklog.record(
            "cleanup",
            "agent close failed",
            error_type=_safe_exception_type(exc),
        )


def _validation_error_detail(exc: Exception) -> dict[str, Any]:
    raw_text = getattr(exc, "raw_text", None)
    if not isinstance(raw_text, str):
        return {"error_type": type(exc).__name__}
    return {
        "error_type": type(exc).__name__,
        "raw_text_length": len(raw_text),
        "raw_text_sha256": _text_digest(raw_text),
    }


def review_request(
    request: Any,
    *,
    policy: dict[str, Any] | None,
    rules: list[dict[str, Any]] | None,
    config_findings: list[dict[str, str]] | None,
    config_path: str | None,
    agent_id: str | None,
    session_id: str,
    quirklog: Any,
    spent_today: float | int = 0,
    spent_lifetime: float | int = 0,
) -> dict[str, Any]:
    """Run the OpenMinion verdict agent against an immutable request snapshot."""

    baseline = run_checks_with_config(
        request,
        policy=policy,
        rules=rules,
        spent_today=spent_today,
        spent_lifetime=spent_lifetime,
        config_findings=config_findings,
    )
    context: dict[str, Any] = {
        "request": request,
        "baseline": baseline,
        "policy": policy or {},
        "proof": {},
    }
    context_token = _bound_context.set(context)
    agent: Agent | None = None
    retry_agent: Agent | None = None

    instructions = (
        "You are Warden, an automated security & policy guard. "
        "Call run_all_checks with no arguments. Base your verdict ONLY on that "
        "tool output. Return JSON: decision (ALLOW/DENY/ESCALATE), reason, "
        "risk_score (0-100), evidence (list of {check,severity,message,detail}), "
        "agent, action. DENY on any non-schema ERROR; ESCALATE on schema errors "
        "or warnings; ALLOW only when clean. Your decision must match the "
        "deterministic baseline decision."
    )

    total_start = time.perf_counter()
    try:
        first_start = time.perf_counter()
        agent = _build_agent(
            config_path=config_path,
            agent_id=agent_id,
            instructions=instructions,
            session_id=session_id,
        )
        try:
            result = agent.run("Review the bound request and return the verdict.")
            first_ms = int((time.perf_counter() - first_start) * 1000)
        except AgentOutputValidationError as exc:
            first_ms = int((time.perf_counter() - first_start) * 1000)
            quirklog.record(
                "schema_validation",
                "model output failed Verdict validation; retrying once",
                **_validation_error_detail(exc),
            )
            _close_agent(agent, quirklog)
            agent = None
            context["proof"] = {}

            retry_instructions = instructions + " Return ONLY the JSON object, no prose."
            retry_agent = _build_agent(
                config_path=config_path,
                agent_id=agent_id,
                instructions=retry_instructions,
                session_id=session_id,
            )
            try:
                result = retry_agent.run(
                    "Review the bound request and return the verdict."
                )
            except AgentOutputValidationError as retry_exc:
                quirklog.record(
                    "schema_validation",
                    "retry model output failed Verdict validation",
                    **_validation_error_detail(retry_exc),
                )
                raise

        total_ms = int((time.perf_counter() - total_start) * 1000)
        raw_metadata = dict(result.metadata)
        captured = _harvest_metadata(quirklog, raw_metadata)
        model_output = result.output
        if isinstance(model_output, Verdict):
            model_verdict = model_output.model_dump()
        else:
            model_verdict = Verdict.model_validate(model_output).model_dump()
        attempt = 2 if retry_agent is not None else 1
        proof = dict(context.get("proof") or {})
        verdict, tool_proof = _enforce_baseline(
            baseline,
            model_verdict,
            raw_metadata,
            proof,
        )
        captured["mode"] = "model"
        verdict["_run"] = captured
        if retry_agent is not None:
            verdict["_retry"] = True
        verdict["_provenance"] = build_provenance(
            request=request,
            policy=policy,
            rules=rules,
            spent_today=spent_today,
            spent_lifetime=spent_lifetime,
            session_id=session_id,
            baseline_reason=baseline["reason"],
            model_reason=model_verdict["reason"],
            attempt=attempt,
            tool_proof=tool_proof,
        )
        quirklog.record(
            "cold_start",
            "agent attempt and total latency measured",
            first_attempt_ms=first_ms,
            total_ms=total_ms,
            attempt=attempt,
            session_id=session_id,
        )
        return verdict
    except AgentIntegrityError:
        raise
    except Exception as exc:
        raise AgentReviewError(
            "model-backed review failed before a verified verdict was produced",
            baseline=baseline,
        ) from exc
    finally:
        _close_agent(agent, quirklog)
        _close_agent(retry_agent, quirklog)
        _bound_context.reset(context_token)


def review(
    request_path: str,
    *,
    policy_path: str,
    rules_path: str,
    config_path: str | None,
    agent_id: str | None,
    session_id: str,
    quirklog: Any,
    spent_today: float | int = 0,
    spent_lifetime: float | int = 0,
) -> dict[str, Any]:
    """Path-based compatibility wrapper around :func:`review_request`."""

    with open(request_path, "r", encoding="utf-8") as handle:
        request = json.load(handle)
    policy, rules, config_findings = load_check_config(
        policy_path=policy_path,
        rules_path=rules_path,
    )
    return review_request(
        request,
        policy=policy,
        rules=rules,
        config_findings=config_findings,
        config_path=config_path,
        agent_id=agent_id,
        session_id=session_id,
        quirklog=quirklog,
        spent_today=spent_today,
        spent_lifetime=spent_lifetime,
    )
