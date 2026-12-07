"""OpenMinion 0.1 agent layer for Warden.

This module is the *only* place that imports OpenMinion and pydantic. It is
imported lazily by the runner so the deterministic offline path stays
dependency-free.

Building blocks exercised here:

* **Tools** — deterministic checks are exposed as read-only tools.
* **Tool-calling** — the first tool call is forced and then verified.
* **Structured output** — the model returns a validated ``Verdict`` through
  the typed ``submit_verdict`` tool.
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
import time
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

from openminion import Agent, AgentOutputValidationError, tool

from .checks import load_check_config, run_checks_with_config
from .errors import safe_exception_type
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

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, value: Any) -> Any:
        """Accept common severity spellings without widening the vocabulary.

        The model's evidence is advisory and is replaced by the deterministic
        baseline evidence after enforcement, so a model that writes "critical"
        or "warning" should not lose an otherwise valid verdict. Only known
        synonyms are mapped; anything else still fails validation.
        """

        if isinstance(value, str):
            token = value.strip().lower()
            synonyms = {
                "error": Severity.ERROR,
                "critical": Severity.ERROR,
                "fatal": Severity.ERROR,
                "high": Severity.ERROR,
                "warn": Severity.WARN,
                "warning": Severity.WARN,
                "medium": Severity.WARN,
                "info": Severity.INFO,
                "informational": Severity.INFO,
                "low": Severity.INFO,
            }
            if token in synonyms:
                return synonyms[token]
        return value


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


def _build_evidence_tools(context: dict[str, Any]) -> tuple[Any, Any, Any]:
    """Create the evidence tools bound to one review.

    The tools close over the review context rather than reading it from a
    ``ContextVar``. OpenMinion executes tools inside its own runtime context,
    where a ``ContextVar`` set by the caller is not visible: the tool call
    then fails with "Warden evidence tool called without a bound review" even
    though the run reports a tool call. A closure travels with the tool
    object, so the binding survives that boundary, and each review still gets
    its own isolated context and proof.

    ``submit_verdict`` is how the model returns its decision. OpenMinion
    0.1.25 applies ``output_type`` as a post-turn coercion of the reply
    *text*: a prose reply raises ``AgentOutputValidationError`` and the run
    metadata is lost, so the caller cannot verify that the evidence tool ran.
    A typed tool call keeps the decision structured, keeps the metadata
    available for verification, and works on providers that wrap or prefix
    their replies. The tool refuses to accept a verdict before the bound
    evidence has been produced, so the model cannot decide without reading
    the deterministic baseline.
    """

    @tool(name="run_all_checks", min_scope="READ_ONLY", idempotent=True)
    def run_all_checks() -> str:
        """Return the bound deterministic baseline evidence as JSON.

        The request, active policy, and rules are bound to this review. The
        model cannot supply filesystem paths or substitute another request. A
        successful call also records proof used by the post-run integrity
        gate.
        """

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

        return _canonical_json(context.get("policy") or {})

    @tool(name="submit_verdict", min_scope="READ_ONLY", idempotent=True)
    def submit_verdict(decision: str = "", reason: str = "") -> str:
        """Submit the final verdict for this review.

        Call ``run_all_checks`` first and base the verdict only on its
        output. ``decision`` must be ALLOW, DENY, or ESCALATE and ``reason``
        must be one sentence grounded in that evidence.
        """

        proof = context.get("proof")
        evidence_ready = (
            isinstance(proof, dict) and proof.get("run_all_checks_ok") is True
        )
        if not evidence_ready:
            # Return a rejection instead of raising: the runtime reports a
            # raised tool error as a generic failure, so the model would not
            # see why it was rejected and could repeat the same call.
            return _canonical_json(
                {
                    "status": "rejected",
                    "detail": (
                        "Call run_all_checks before submit_verdict; the verdict "
                        "must be based on the bound deterministic evidence."
                    ),
                }
            )

        normalized = str(decision or "").strip().upper()
        if normalized not in {"ALLOW", "DENY", "ESCALATE"}:
            return _canonical_json(
                {
                    "status": "rejected",
                    "detail": "decision must be exactly ALLOW, DENY, or ESCALATE",
                }
            )
        text = str(reason or "").strip()
        if not text:
            return _canonical_json(
                {
                    "status": "rejected",
                    "detail": "reason must be a non-empty sentence",
                }
            )

        submission = {"decision": normalized, "reason": text}
        context["submission"] = submission
        return _canonical_json(submission)

    return run_all_checks, describe_policy, submit_verdict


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


def _tool_result_payloads(entry: dict[str, Any]) -> list[str]:
    """Return every textual payload a tool result may carry.

    OpenMinion 0.1.25 exposes a successful tool call as
    ``{"content": "Tool executed successfully", "data": {"data": "<result>"}}``
    where the function's return value lives under ``data.data``. Other runtime
    profiles put it directly in ``content`` or under ``data.content``,
    ``data.output``, or ``data.result``. The verifier accepts all of them and
    then requires one of them to match the exact canonical baseline digest, so
    a generic status string can never satisfy the gate.
    """

    payloads: list[str] = []

    def _add(value: Any) -> None:
        if isinstance(value, str) and value not in payloads:
            payloads.append(value)

    _add(entry.get("content"))
    data = entry.get("data")
    if isinstance(data, dict):
        for key in ("data", "content", "output", "result"):
            _add(data.get(key))
    elif isinstance(data, str):
        _add(data)
    return payloads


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
    # satisfying the proof gate, and a generic status string (for example
    # "Tool executed successfully") from standing in for the evidence.
    content_digests = sorted(
        {
            _text_digest(payload)
            for entry in successful
            for payload in _tool_result_payloads(entry)
        }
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


def _verdict_from_submission(
    context: dict[str, Any],
    baseline: dict[str, Any],
    metadata: dict[str, Any],
) -> dict[str, Any] | None:
    """Validate the verdict the model submitted through ``submit_verdict``.

    The submission is the model's own structured decision. It is validated
    with the same :class:`Verdict` model used everywhere else, so the accepted
    vocabulary is closed and the risk score stays bounded. A submission that
    does not validate is treated as absent: the caller then fails closed.

    The runtime metadata must also show a successful ``submit_verdict`` call,
    so a verdict that never travelled through the SDK's tool channel cannot
    satisfy the gate.
    """

    submitted = [
        entry
        for entry in _tool_results(metadata)
        if "submit_verdict"
        in {
            str(entry.get("tool_name") or ""),
            str(entry.get("name") or ""),
            str(entry.get("model_tool_name") or ""),
        }
        and entry.get("ok") is True
    ]
    if not submitted:
        return None

    submission = context.get("submission")
    if not isinstance(submission, dict):
        return None
    decision = str(submission.get("decision") or "").strip().upper()
    reason = str(submission.get("reason") or "").strip()
    if decision not in {"ALLOW", "DENY", "ESCALATE"} or not reason:
        return None

    try:
        verdict = Verdict(
            decision=decision,
            reason=reason,
            risk_score=int(baseline.get("risk_score") or 0),
            evidence=list(baseline.get("evidence") or []),
            agent=baseline.get("agent"),
            action=baseline.get("action"),
        )
    except (ValueError, TypeError):
        return None
    return verdict.model_dump()


def _enforce_baseline(
    baseline: dict[str, Any],
    model_verdict: dict[str, Any],
    metadata: dict[str, Any],
    proof: dict[str, Any],
    tool_proof: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Fail closed and prevent the model from weakening deterministic findings."""

    if tool_proof is None:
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


def _resolve_model_id(config_path: str | None, agent_id: str | None) -> str | None:
    """Return the provider model id the runtime would use, if it can be read.

    OpenMinion 0.1.25 writes a fixed ``"brain-orchestrator"`` string into
    ``result.metadata["model"]`` regardless of which provider model actually
    served the turn, so the runtime metadata alone cannot identify the model
    in an audit artifact. The configured model id is recoverable from the
    OpenMinion config, and recording it keeps the provenance record meaningful.

    The config is read directly rather than through ``APIRuntime`` so that no
    provider credential is required: building a runtime would fail without an
    API key even though the configuration is perfectly readable.
    """

    if not config_path:
        return None
    try:
        raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None

    agents = raw.get("agents")
    if not isinstance(agents, dict) or not agents:
        return None

    profile_id = str(agent_id or "").strip()
    if not profile_id:
        profile_id = str(raw.get("default_agent") or "").strip()
    profile = agents.get(profile_id) if profile_id else None
    if not isinstance(profile, dict):
        # Fall back to the single configured profile so a config without a
        # ``default_agent`` still yields a usable identifier.
        profiles = [value for value in agents.values() if isinstance(value, dict)]
        if len(profiles) != 1:
            return None
        profile = profiles[0]

    connections = profile.get("model_connections")
    if not isinstance(connections, dict) or not connections:
        return None

    candidates: list[tuple[bool, str]] = []
    for connection in connections.values():
        if not isinstance(connection, dict):
            continue
        is_default = bool(connection.get("default"))
        for model in connection.get("models") or []:
            name = str(model or "").strip()
            if name:
                candidates.append((is_default, name))
    if not candidates:
        return None
    candidates.sort(key=lambda item: not item[0])
    return candidates[0][1]


def _build_agent(
    *,
    config_path: str | None,
    agent_id: str | None,
    instructions: str,
    session_id: str,
    tools: list[Any] | None = None,
) -> Agent:
    # ``output_type`` is deliberately left unset. OpenMinion 0.1.25 coerces
    # ``output_type`` from the reply *text* after the turn, and the runtime
    # prefixes the reply with the agent name and appends trailer blocks. A
    # prose or wrapped reply then raises ``AgentOutputValidationError`` and
    # the run metadata is discarded, which would leave the caller unable to
    # verify that the bound evidence tool actually ran. The model returns its
    # verdict through the typed ``submit_verdict`` tool instead, and the
    # verdict is validated by the same Pydantic model below.
    return Agent(
        config_path=config_path,
        agent_id=agent_id,
        instructions=instructions,
        tools=tools if tools is not None else list(_build_evidence_tools({})),
        forced_tools=["run_all_checks"],
        session_id=session_id,
    )


def _safe_exception_type(exc: BaseException) -> str:
    """Return a bounded exception type without provider-supplied messages."""

    return safe_exception_type(exc)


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
        "submission": None,
    }
    evidence_tools = list(_build_evidence_tools(context))
    agent: Agent | None = None
    retry_agent: Agent | None = None

    instructions = (
        "You are Warden, an automated security & policy guard. "
        "Call run_all_checks with no arguments. Base your verdict ONLY on that "
        "tool output. Then call submit_verdict with decision (ALLOW, DENY, or "
        "ESCALATE) and a one-sentence reason grounded in the evidence. "
        "DENY on any non-schema ERROR; ESCALATE on schema errors or warnings; "
        "ALLOW only when clean. Your decision must match the deterministic "
        "baseline decision. Do not reply with JSON text: submit the verdict "
        "through the submit_verdict tool."
    )

    total_start = time.perf_counter()
    try:
        first_start = time.perf_counter()
        agent = _build_agent(
            config_path=config_path,
            agent_id=agent_id,
            instructions=instructions,
            session_id=session_id,
            tools=evidence_tools,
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
            context["submission"] = None

            retry_instructions = (
                instructions
                + " Your entire reply must be the JSON object itself, starting"
                " with { and ending with }."
            )
            retry_agent = _build_agent(
                config_path=config_path,
                agent_id=agent_id,
                instructions=retry_instructions,
                session_id=session_id,
                tools=evidence_tools,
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
        attempt = 2 if retry_agent is not None else 1
        proof = dict(context.get("proof") or {})
        # Verify the evidence tool first: a run that never produced the bound
        # baseline is rejected for that reason, before the submitted decision
        # is even considered.
        tool_proof = _verify_evidence_tool(raw_metadata, proof, baseline)
        model_verdict = _verdict_from_submission(context, baseline, raw_metadata)
        if model_verdict is None:
            raise AgentIntegrityError(
                "model did not submit a verdict through submit_verdict; verdict rejected",
                baseline=baseline,
            )
        verdict, tool_proof = _enforce_baseline(
            baseline,
            model_verdict,
            raw_metadata,
            proof,
            tool_proof=tool_proof,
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
            model_id=_resolve_model_id(config_path, agent_id),
            provider=str(raw_metadata.get("provider") or "") or None,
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
        context["proof"] = {}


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
