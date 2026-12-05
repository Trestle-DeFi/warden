"""OpenMinion 0.1 agent layer for Warden.

This module is the *only* place that imports OpenMinion and pydantic. It is
imported lazily by the runner so the deterministic offline path stays
dependency-free.

Building blocks exercised here:

* **Tools** — ``run_all_checks`` and ``describe_policy`` are pure-Python
  functions decorated with ``openminion.tool`` and exposed to the model.
* **Tool-calling** — the first tool call is forced (``forced_tools``) so the
  model must gather deterministic evidence before it reasons.
* **Structured output** — the model must return a validated ``Verdict``.
* **Sessions** — one ``session_id`` per review, inspectable afterwards.
* **Run inspection** — ``result.metadata`` is harvested into the quirk log.
* **Schema / retry behavior** — ``AgentOutputValidationError`` is caught,
  logged with its ``raw_text``, and retried once with a stricter instruction.
"""

from __future__ import annotations

import json
import time
from typing import Any

from pydantic import BaseModel, Field

from openminion import Agent, AgentOutputValidationError, ProviderError, tool

from .checks import run_checks

# Fields harvested from result.metadata for the run-inspection evidence.
_INSPECT_FIELDS = (
    "tool_calls_count",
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


class Evidence(BaseModel):
    check: str
    severity: str
    message: str
    detail: str = ""


class Verdict(BaseModel):
    """Structured verdict the model must return."""

    decision: str = Field(description="ALLOW, DENY or ESCALATE")
    reason: str = Field(description="one-sentence justification grounded in evidence")
    risk_score: int = Field(ge=0, le=100)
    evidence: list[Evidence] = Field(default_factory=list)
    agent: str | None = None
    action: str | None = None


@tool(min_scope="READ_ONLY", idempotent=True)
def run_all_checks(
    request_path: str,
    policy_path: str,
    rules_path: str,
    spent_today: float = 0.0,
    spent_lifetime: float = 0.0,
) -> str:
    """Run the deterministic schema/pattern/policy checks and return JSON evidence."""

    with open(request_path, "r", encoding="utf-8") as handle:
        request = json.load(handle)
    result = run_checks(
        request,
        policy_path=policy_path,
        rules_path=rules_path,
        spent_today=spent_today,
        spent_lifetime=spent_lifetime,
    )
    return json.dumps(result)


@tool(min_scope="READ_ONLY", idempotent=True)
def describe_policy(policy_path: str) -> str:
    """Return the active policy (caps, allowlist, currencies) as JSON."""

    from .checks.policy import load_policy

    return json.dumps(load_policy(policy_path))


def _harvest_metadata(quirklog: Any, metadata: dict[str, Any]) -> dict[str, Any]:
    captured = {field: metadata.get(field) for field in _INSPECT_FIELDS}
    quirklog.record(
        "run_inspection",
        "harvested run/session metadata from result.metadata",
        **{k: v for k, v in captured.items() if v is not None},
    )
    return captured


def review(
    request_path: str,
    *,
    policy_path: str,
    rules_path: str,
    config_path: str | None,
    agent_id: str | None,
    session_id: str,
    quirklog: Any,
    spent_today: float = 0.0,
    spent_lifetime: float = 0.0,
) -> dict[str, Any]:
    """Run the OpenMinion verdict agent and return a plain verdict dict.

    Raises ``ProviderError`` / ``AgentOutputValidationError`` only after logging;
    the caller decides how to present the failure.
    """

    instructions = (
        "You are Warden, an automated security & policy guard. "
        f"Call run_all_checks with request_path='{request_path}', "
        f"policy_path='{policy_path}', rules_path='{rules_path}', "
        f"spent_today={spent_today}, spent_lifetime={spent_lifetime}. "
        "Base your verdict ONLY on that tool output. "
        "Return JSON: decision (ALLOW/DENY/ESCALATE), reason, risk_score (0-100), "
        "evidence (list of {check,severity,message,detail}), agent, action. "
        "DENY on any ERROR; ESCALATE on schema errors; ALLOW only when clean."
    )

    cold_start = time.perf_counter()
    agent = Agent(
        config_path=config_path,
        agent_id=agent_id,
        instructions=instructions,
        tools=[run_all_checks, describe_policy],
        forced_tools=["run_all_checks"],
        output_type=Verdict,
        session_id=session_id,
    )

    try:
        result = agent.run(f"Review the request at {request_path}")
        cold_ms = int((time.perf_counter() - cold_start) * 1000)
        quirklog.record(
            "cold_start",
            "first Agent.run completed (construct + run)",
            cold_start_ms=cold_ms,
            session_id=session_id,
        )
        captured = _harvest_metadata(quirklog, dict(result.metadata))
        verdict = result.output.model_dump()
        verdict["baseline"] = False
        verdict["_run"] = captured
        return verdict
    except AgentOutputValidationError as exc:
        quirklog.record(
            "schema_validation",
            "model output failed Verdict validation; retrying once",
            raw_text=getattr(exc, "raw_text", None),
        )
        retry_instructions = instructions + " Return ONLY the JSON object, no prose."
        retry_agent = Agent(
            config_path=config_path,
            agent_id=agent_id,
            instructions=retry_instructions,
            tools=[run_all_checks, describe_policy],
            forced_tools=["run_all_checks"],
            output_type=Verdict,
            session_id=session_id,
        )
        result = retry_agent.run(f"Review the request at {request_path}")
        _harvest_metadata(quirklog, dict(result.metadata))
        verdict = result.output.model_dump()
        verdict["baseline"] = False
        verdict["_retry"] = True
        return verdict
    finally:
        agent.close()