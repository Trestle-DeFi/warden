"""Agent enforcement tests using lightweight OpenMinion result fakes."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

pytest.importorskip("openminion")

from warden import agent as agent_module  # noqa: E402

_ROOT = Path(__file__).resolve().parents[1]
_POLICY = _ROOT / "policy" / "policy.json"
_RULES = _ROOT / "policy" / "rules.json"
_REQUEST = _ROOT / "examples" / "request_over_cap.json"


class FakeLog:
    def __init__(self) -> None:
        self.events = []

    def record(self, category: str, summary: str, **detail) -> None:
        self.events.append((category, summary, detail))


class FakeAgent:
    instances = []
    decision = "ALLOW"
    reason = "model incorrectly allowed it"
    metadata = None
    call_tool = False

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.closed = False
        self.__class__.instances.append(self)

    def run(self, message: str):
        if self.call_tool:
            # The real OpenMinion runtime invokes the decorated function. Calling
            # it here updates the same bound proof that the integrity gate reads.
            self.kwargs["tools"][0]()
        output = self.kwargs["output_type"](
            decision=self.decision,
            reason=self.reason,
            risk_score=0,
            evidence=[],
        )
        metadata = self.metadata
        if metadata is None:
            metadata = {
                "tool_calls_count": "1",
                "tool_results": json.dumps(
                    [
                        {
                            "name": "run_all_checks",
                            "tool_name": "run_all_checks",
                            "ok": True,
                            "content": self.kwargs["tools"][0](),
                        }
                    ]
                ),
            }
        return SimpleNamespace(output=output, metadata=metadata)

    def close(self) -> None:
        self.closed = True


class ConfigurableAgent(FakeAgent):
    """Fake agent whose per-instance decision is set after construction."""

    decision = "DENY"
    reason = "The per-action cap is exceeded."

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self.decision = self.__class__.decision
        self.reason = self.__class__.reason


def _review(monkeypatch, **overrides):
    # Reset only per-run fake state.  Preserve decision/reason configured by
    # the individual test immediately before this helper is called.
    FakeAgent.instances = []
    FakeAgent.metadata = None
    FakeAgent.call_tool = False
    monkeypatch.setattr(agent_module, "Agent", FakeAgent)
    kwargs = {
        "policy_path": str(_POLICY),
        "rules_path": str(_RULES),
        "config_path": None,
        "agent_id": None,
        "session_id": "test-session",
        "quirklog": FakeLog(),
    }
    kwargs.update(overrides)
    return agent_module.review(str(_REQUEST), **kwargs)


def test_model_cannot_override_deterministic_deny(monkeypatch):
    FakeAgent.decision = "ALLOW"
    FakeAgent.reason = "model incorrectly allowed it"
    FakeAgent.call_tool = True
    with pytest.raises(agent_module.AgentIntegrityError, match="conflicts"):
        _review(monkeypatch)
    assert FakeAgent.instances
    assert all(instance.closed for instance in FakeAgent.instances)


def test_missing_tool_call_is_rejected(monkeypatch):
    FakeAgent.decision = "ALLOW"
    FakeAgent.reason = "model incorrectly allowed it"

    class NoToolAgent(FakeAgent):
        def run(self, message: str):
            output = self.kwargs["output_type"](
                decision="DENY",
                reason="denied",
                risk_score=40,
                evidence=[],
            )
            return SimpleNamespace(
                output=output,
                metadata={"tool_calls_count": "0", "tool_results": "[]"},
            )

    NoToolAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", NoToolAgent)
    with pytest.raises(agent_module.AgentIntegrityError, match="did not call"):
        agent_module.review(
            str(_REQUEST),
            policy_path=str(_POLICY),
            rules_path=str(_RULES),
            config_path=None,
            agent_id=None,
            session_id="test-session",
            quirklog=FakeLog(),
        )
    assert all(instance.closed for instance in NoToolAgent.instances)


def test_successful_model_review_enforces_baseline_and_provenance(monkeypatch):
    FakeAgent.call_tool = True
    FakeAgent.decision = "DENY"
    FakeAgent.reason = "The per-action cap is exceeded."

    verdict = _review(monkeypatch)

    assert verdict["decision"] == "DENY"
    assert verdict["baseline"] is False
    assert verdict["deterministic_enforced"] is True
    assert verdict["tool_evidence_verified"] is True
    assert verdict["model_reason"] == "The per-action cap is exceeded."
    assert verdict["baseline_decision"] == "DENY"
    assert verdict["model_decision"] == "DENY"
    assert verdict["evidence"][0]["message"] == "amount exceeds per-action cap"
    assert verdict["_provenance"]["tool_proof"]["run_all_checks_ok"] is True
    assert len(verdict["_provenance"]["request_sha256"]) == 64
    assert len(verdict["_provenance"]["policy_sha256"]) == 64
    assert len(verdict["_provenance"]["rules_sha256"]) == 64


@pytest.mark.parametrize(
    "output_field",
    ["content", "data.content", "data.output", "data.result"],
)
def test_openminion_tool_result_content_shapes_are_accepted(monkeypatch, output_field):
    class DataResultAgent(FakeAgent):
        def run(self, message: str):
            canonical = self.kwargs["tools"][0]()
            entry = {
                "name": "run_all_checks",
                "tool_name": "run_all_checks",
                "ok": True,
                "verified": True,
            }
            if output_field == "content":
                entry["content"] = canonical
            else:
                key = output_field.split(".", 1)[1]
                entry["data"] = {key: canonical}
            return SimpleNamespace(
                output=self.kwargs["output_type"](
                    decision="DENY",
                    reason="denied",
                    risk_score=40,
                    evidence=[],
                ),
                metadata={
                    "tool_calls_count": "1",
                    "tool_results": json.dumps([entry]),
                },
            )

    DataResultAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", DataResultAgent)
    verdict = agent_module.review(
        str(_REQUEST),
        policy_path=str(_POLICY),
        rules_path=str(_RULES),
        config_path=None,
        agent_id=None,
        session_id="test-session",
        quirklog=FakeLog(),
    )
    assert verdict["decision"] == "DENY"
    assert verdict["tool_evidence_verified"] is True


def test_tool_result_for_another_tool_is_rejected(monkeypatch):
    FakeAgent.decision = "ALLOW"
    FakeAgent.reason = "model incorrectly allowed it"

    class WrongToolAgent(FakeAgent):
        def run(self, message: str):
            self.kwargs["tools"][0]()
            output = self.kwargs["output_type"](
                decision="DENY",
                reason="denied",
                risk_score=40,
                evidence=[],
            )
            return SimpleNamespace(
                output=output,
                metadata={
                    "tool_calls_count": "1",
                    "tool_results": json.dumps(
                        [{"name": "describe_policy", "ok": True, "content": "{}"}]
                    ),
                },
            )

    WrongToolAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", WrongToolAgent)
    with pytest.raises(agent_module.AgentIntegrityError, match="did not contain"):
        agent_module.review(
            str(_REQUEST),
            policy_path=str(_POLICY),
            rules_path=str(_RULES),
            config_path=None,
            agent_id=None,
            session_id="test-session",
            quirklog=FakeLog(),
        )
    assert all(instance.closed for instance in WrongToolAgent.instances)


def test_failed_evidence_tool_is_rejected(monkeypatch):
    FakeAgent.decision = "ALLOW"
    FakeAgent.reason = "model incorrectly allowed it"

    class FailedToolAgent(FakeAgent):
        def run(self, message: str):
            self.kwargs["tools"][0]()
            output = self.kwargs["output_type"](
                decision="DENY",
                reason="denied",
                risk_score=40,
                evidence=[],
            )
            return SimpleNamespace(
                output=output,
                metadata={
                    "tool_calls_count": "1",
                    "tool_results": json.dumps(
                        [
                            {
                                "name": "run_all_checks",
                                "tool_name": "run_all_checks",
                                "ok": False,
                                "content": "",
                            }
                        ]
                    ),
                },
            )

    FailedToolAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", FailedToolAgent)
    with pytest.raises(agent_module.AgentIntegrityError, match="not successful"):
        agent_module.review(
            str(_REQUEST),
            policy_path=str(_POLICY),
            rules_path=str(_RULES),
            config_path=None,
            agent_id=None,
            session_id="test-session",
            quirklog=FakeLog(),
        )
    assert all(instance.closed for instance in FailedToolAgent.instances)


def test_tampered_tool_output_is_rejected(monkeypatch):
    FakeAgent.decision = "ALLOW"
    FakeAgent.reason = "model incorrectly allowed it"

    class TamperedToolAgent(FakeAgent):
        def run(self, message: str):
            self.kwargs["tools"][0]()
            output = self.kwargs["output_type"](
                decision="DENY",
                reason="denied",
                risk_score=40,
                evidence=[],
            )
            return SimpleNamespace(
                output=output,
                metadata={
                    "tool_calls_count": "1",
                    "tool_results": json.dumps(
                        [
                            {
                                "name": "run_all_checks",
                                "tool_name": "run_all_checks",
                                "ok": True,
                                "content": '{"decision":"ALLOW"}',
                            }
                        ]
                    ),
                },
            )

    TamperedToolAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", TamperedToolAgent)
    with pytest.raises(agent_module.AgentIntegrityError, match="did not match"):
        agent_module.review(
            str(_REQUEST),
            policy_path=str(_POLICY),
            rules_path=str(_RULES),
            config_path=None,
            agent_id=None,
            session_id="test-session",
            quirklog=FakeLog(),
        )
    assert all(instance.closed for instance in TamperedToolAgent.instances)


def test_model_provider_failure_preserves_deny_baseline(monkeypatch):
    FakeAgent.decision = "ALLOW"
    FakeAgent.reason = "model incorrectly allowed it"

    class BrokenAgent(FakeAgent):
        def run(self, message: str):
            raise RuntimeError("provider unavailable")

    BrokenAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", BrokenAgent)
    with pytest.raises(agent_module.AgentReviewError) as exc_info:
        agent_module.review(
            str(_REQUEST),
            policy_path=str(_POLICY),
            rules_path=str(_RULES),
            config_path=None,
            agent_id=None,
            session_id="test-session",
            quirklog=FakeLog(),
        )
    assert exc_info.value.baseline is not None
    assert exc_info.value.baseline["decision"] == "DENY"
    assert all(instance.closed for instance in BrokenAgent.instances)


def test_provider_prompt_excludes_request_payload_recipient_and_secrets(monkeypatch):
    secret = "sk-provider-payload-must-not-leak"
    recipient = "0xRecipientMustNotReachProvider111111111111111111"

    class PromptCaptureAgent(FakeAgent):
        decision = "DENY"
        reason = "denied"

        def run(self, message: str):
            self.message = message
            return super().run(message)

    PromptCaptureAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", PromptCaptureAgent)
    request = json.loads(_REQUEST.read_text(encoding="utf-8"))
    request["payload"] = secret
    request["recipient"] = recipient

    verdict = agent_module.review_request(
        request,
        policy=json.loads(_POLICY.read_text(encoding="utf-8")),
        rules=None,
        config_findings=[],
        config_path=None,
        agent_id=None,
        session_id="secret-safe-session",
        quirklog=FakeLog(),
    )

    assert verdict["decision"] == "DENY"
    assert PromptCaptureAgent.instances
    prompt = PromptCaptureAgent.instances[0].message
    assert secret not in prompt
    assert recipient not in prompt
    assert "sk-provider-payload" not in prompt
    assert "Review the bound request and return the verdict." in prompt


def test_evidence_tool_output_excludes_raw_payload_recipient_and_secret(monkeypatch):
    secret = "sk-evidence-tool-must-not-leak"
    recipient = "0xEvidenceRecipientMustNotLeak111111111111111111"

    class EvidenceCaptureAgent(FakeAgent):
        decision = "DENY"
        reason = "denied"

        def run(self, message: str):
            canonical = self.kwargs["tools"][0]()
            self.evidence_output = canonical
            return super().run(message)

    EvidenceCaptureAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", EvidenceCaptureAgent)
    request = json.loads(_REQUEST.read_text(encoding="utf-8"))
    request["payload"] = secret
    request["recipient"] = recipient

    agent_module.review_request(
        request,
        policy=json.loads(_POLICY.read_text(encoding="utf-8")),
        rules=None,
        config_findings=[],
        config_path=None,
        agent_id=None,
        session_id="evidence-safe-session",
        quirklog=FakeLog(),
    )

    assert EvidenceCaptureAgent.instances
    evidence = EvidenceCaptureAgent.instances[0].evidence_output
    assert secret not in evidence
    assert recipient not in evidence
    assert "sk-evidence-tool" not in evidence
    assert "payment-agent" in evidence
    assert "transfer" in evidence


def test_context_isolated_between_concurrent_reviews(monkeypatch):
    """Bound review context must not cross concurrent review boundaries."""

    import concurrent.futures

    observed: dict[str, dict[str, Any]] = {}
    context_identities: dict[str, int] = {}
    tool_context_ids: dict[str, int] = {}
    start = __import__("threading").Barrier(2)

    class ConcurrentAgent(FakeAgent):
        def run(self, message: str):
            session_id = self.kwargs["session_id"]
            start.wait(timeout=5)
            context = agent_module._current_context()
            observed[session_id] = {
                "baseline_digest": agent_module._baseline_digest(context["baseline"]),
                "request_payload": context["request"]["payload"],
            }
            context_identities[session_id] = id(context)
            self.kwargs["tools"][0]()
            tool_context_ids[session_id] = id(agent_module._current_context())
            output = self.kwargs["output_type"](
                decision="DENY",
                reason="denied",
                risk_score=40,
                evidence=[],
            )
            return SimpleNamespace(
                output=output,
                metadata={
                    "tool_calls_count": "1",
                    "tool_results": json.dumps(
                        [
                            {
                                "name": "run_all_checks",
                                "tool_name": "run_all_checks",
                                "ok": True,
                                "content": agent_module._canonical_json(
                                    agent_module._current_context()["baseline"]
                                ),
                            }
                        ]
                    ),
                },
            )

    ConcurrentAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", ConcurrentAgent)

    def review(label: str):
        request = json.loads(_REQUEST.read_text(encoding="utf-8"))
        request["payload"] = label
        return agent_module.review_request(
            request,
            policy=json.loads(_POLICY.read_text(encoding="utf-8")),
            rules=None,
            config_findings=[],
            config_path=None,
            agent_id=None,
            session_id=label,
            quirklog=FakeLog(),
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(review, label)
            for label in ("first", "second")
        ]
        results = [future.result(timeout=10) for future in futures]
        assert all(result["decision"] == "DENY" for result in results)

    # The two contexts are distinct, and each runtime result matches only its
    # own bound baseline.  (The exact payload differs, so the canonical
    # baselines cannot be accidentally interchangeable.)
    assert set(observed) == {"first", "second"}
    assert len(set(context_identities.values())) == 2
    assert len(set(tool_context_ids.values())) == 2
    assert {item["request_payload"] for item in observed.values()} == {"first", "second"}
    assert agent_module._bound_context.get() is None


def test_context_is_reset_after_integrity_failure(monkeypatch):
    FakeAgent.decision = "ALLOW"
    FakeAgent.reason = "model incorrectly allowed it"
    FakeAgent.call_tool = True
    with pytest.raises(agent_module.AgentIntegrityError):
        _review(monkeypatch)
    assert agent_module._bound_context.get() is None


def test_raw_model_validation_output_is_not_logged(monkeypatch):
    from openminion import AgentOutputValidationError

    FakeAgent.decision = "ALLOW"
    FakeAgent.reason = "model incorrectly allowed it"

    secret = "sk-this-must-not-appear-in-quirk-log"

    class InvalidAgent(FakeAgent):
        def run(self, message: str):
            raise AgentOutputValidationError("invalid", raw_text=secret)

    InvalidAgent.instances = []
    monkeypatch.setattr(agent_module, "Agent", InvalidAgent)
    log = FakeLog()
    with pytest.raises(agent_module.AgentReviewError):
        agent_module.review(
            str(_REQUEST),
            policy_path=str(_POLICY),
            rules_path=str(_RULES),
            config_path=None,
            agent_id=None,
            session_id="test-session",
            quirklog=log,
        )
    rendered = json.dumps(log.to_dict() if hasattr(log, "to_dict") else log.events)
    assert secret not in rendered


def test_structured_output_failure_reports_the_sdk_error_type():
    """A failed retry must name the SDK error, not the chained pydantic error."""

    from openminion import AgentOutputValidationError

    FakeAgent.decision = "ALLOW"
    FakeAgent.reason = "model incorrectly allowed it"

    class InvalidAgent(FakeAgent):
        def run(self, message: str):
            try:
                agent_module.Verdict.model_validate_json("not json")
            except Exception as inner:  # noqa: BLE001
                raise AgentOutputValidationError("invalid", raw_text="not json") from inner
            raise AssertionError("expected a validation failure")

    InvalidAgent.instances = []
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(agent_module, "Agent", InvalidAgent)
    log = FakeLog()
    try:
        with pytest.raises(agent_module.AgentReviewError) as excinfo:
            agent_module.review(
                str(_REQUEST),
                policy_path=str(_POLICY),
                rules_path=str(_RULES),
                config_path=None,
                agent_id=None,
                session_id="test-session",
                quirklog=log,
            )
    finally:
        monkeypatch.undo()

    assert agent_module._safe_exception_type(excinfo.value) == "AgentOutputValidationError"


def test_provider_error_still_reports_the_root_cause_type():
    class ProviderError(Exception):
        pass

    root = ProviderError("boom")
    wrapper = RuntimeError("wrapped")
    wrapper.__cause__ = root

    assert agent_module._safe_exception_type(wrapper) == "ProviderError"


def test_baseline_digest_is_stable():
    baseline = {
        "decision": "DENY",
        "reason": "blocked",
        "risk_score": 40,
        "evidence": [],
        "agent": "a",
        "action": "transfer",
        "baseline": True,
    }
    expected = hashlib.sha256(
        json.dumps(baseline, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert agent_module._baseline_digest(baseline) == expected
