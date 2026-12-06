"""Warden CLI — run the deterministic guard, or the OpenMinion verdict agent.

Offline (zero-secret, no network, no third-party packages)::

    python -m warden.run --request examples/request_over_cap.json --offline

Model-backed (needs a configured OpenMinion provider)::

    python -m warden.run --request examples/request_legit.json \
        --config ~/.openminion/agents.json --agent-id default

Both paths emit the same verdict JSON shape, so reviewers can reproduce the
deterministic result instantly and then verify the agent agrees. The model path
always enforces the independently computed deterministic baseline.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from .artifacts import write_artifacts
from .checks import load_check_config, run_checks_with_config
from .provenance import build_provenance
from .quirks import QuirkLog


def _decimal_arg(value: str) -> Decimal:
    try:
        parsed = Decimal(value)
    except InvalidOperation as exc:
        raise argparse.ArgumentTypeError(f"invalid decimal value: {value}") from exc
    if not parsed.is_finite() or parsed < 0:
        raise argparse.ArgumentTypeError(
            "prior spend must be a finite, non-negative number"
        )
    return parsed


def _load_request(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _emit(verdict: dict[str, Any], out_path: str | None) -> None:
    text = json.dumps(verdict, indent=2, sort_keys=True, default=str)
    print(text)
    if out_path:
        output = Path(out_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + "\n", encoding="utf-8")


def _failure_verdict(
    exc: Exception, baseline: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Return a fail-closed verdict without weakening a deterministic DENY."""

    evidence = list((baseline or {}).get("evidence") or [])
    evidence.append(
        {
            "check": "integrity",
            "severity": "ERROR",
            "message": "model-backed review failed",
            "detail": type(exc).__name__,
        }
    )
    baseline_decision = (baseline or {}).get("decision")
    decision = baseline_decision if baseline_decision in {"ALLOW", "DENY", "ESCALATE"} else "ESCALATE"
    if decision == "ALLOW":
        # A model/provider failure cannot turn an otherwise clean request into
        # an approval. Preserve the baseline evidence but fail closed.
        decision = "ESCALATE"
    return {
        "decision": decision,
        "reason": (
            f"model-backed review failed closed; deterministic baseline was {baseline_decision}"
            if baseline_decision
            else "model-backed review failed closed before producing a verdict"
        ),
        "risk_score": 100,
        "evidence": evidence,
        "agent": (baseline or {}).get("agent"),
        "action": (baseline or {}).get("action"),
        "baseline": True,
        "deterministic_enforced": baseline_decision in {"DENY", "ESCALATE"},
        "tool_evidence_verified": False,
    }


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


def _write_quirklog(quirklog: QuirkLog, base: str | None) -> None:
    if base:
        try:
            quirklog.write(base)
        except OSError as exc:
            print(f"could not write quirk log: {exc}", file=sys.stderr)
    else:
        print(f"[{quirklog.summary()}]", file=sys.stderr)


def _write_artifacts(
    output_dir: str,
    *,
    facts: dict[str, Any],
    verdict: dict[str, Any],
    request: Any,
) -> bool:
    try:
        artifacts = write_artifacts(
            output_dir,
            facts=facts,
            verdict=verdict,
            request=request,
            provenance=verdict.get("_provenance"),
        )
    except (OSError, TypeError, ValueError) as exc:
        print(f"could not write audit artifacts: {exc}", file=sys.stderr)
        return False
    for name, path in artifacts.items():
        print(f"[artifact:{name}] {path}", file=sys.stderr)
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden — security & policy guard agent")
    parser.add_argument("--request", required=True, help="path to the request JSON")
    parser.add_argument("--offline", action="store_true", help="deterministic only; no OpenMinion")
    parser.add_argument("--config", default=None, help="OpenMinion config path (agents.json)")
    parser.add_argument("--agent-id", default=None, help="configured OpenMinion agent id")
    parser.add_argument("--session", default=None, help="session id (defaults to a fresh UUID)")
    parser.add_argument(
        "--policy",
        default=None,
        help="policy JSON path (defaults to the packaged policy)",
    )
    parser.add_argument(
        "--rules",
        default=None,
        help="pattern rules JSON path (defaults to the packaged rules)",
    )
    parser.add_argument("--spent-today", type=_decimal_arg, default=Decimal("0"))
    parser.add_argument("--spent-lifetime", type=_decimal_arg, default=Decimal("0"))
    parser.add_argument("--out", default=None, help="write verdict JSON here")
    parser.add_argument(
        "--artifacts-dir",
        default=None,
        help="write facts.json, verdict.json and report.md here",
    )
    parser.add_argument("--quirk-log", default=None, help="base path for quirk log (.json/.md)")
    args = parser.parse_args(argv)

    quirklog = QuirkLog()
    try:
        request = _load_request(args.request)
    except (OSError, TypeError, ValueError) as exc:
        print(f"could not load request: {exc}", file=sys.stderr)
        return 2

    policy, rules, config_findings = load_check_config(
        policy_path=args.policy,
        rules_path=args.rules,
    )
    session_id = args.session or f"warden-{uuid.uuid4()}"

    if args.offline:
        quirklog.record(
            "offline",
            "deterministic mode: OpenMinion not invoked (zero-secret path)",
            request=args.request,
        )
        verdict = run_checks_with_config(
            request,
            policy=policy,
            rules=rules,
            spent_today=args.spent_today,
            spent_lifetime=args.spent_lifetime,
            config_findings=config_findings,
        )
        verdict["_run"] = {"mode": "offline"}
        verdict["_provenance"] = build_provenance(
            request=request,
            policy=policy,
            rules=rules,
            spent_today=args.spent_today,
            spent_lifetime=args.spent_lifetime,
            session_id=session_id,
            baseline_reason=verdict["reason"],
            attempt=1,
        )
        facts = {
            "decision": verdict["decision"],
            "reason": verdict["reason"],
            "risk_score": verdict["risk_score"],
            "evidence": verdict["evidence"],
            "baseline_reason": verdict["reason"],
            "model_reason": None,
        }
    else:
        try:
            from .agent import review_request
        except Exception as exc:  # noqa: BLE001
            exception_type = _safe_exception_type(exc)
            quirklog.record(
                "import",
                "failed to import OpenMinion agent layer",
                error_type=exception_type,
            )
            print(
                "OpenMinion is not available. Install it with:\n"
                "  python -m pip install '.[agent]'\n"
                "or run the zero-secret deterministic path with --offline.",
                file=sys.stderr,
            )
            _write_quirklog(quirklog, args.quirk_log)
            return 2

        quirklog.record(
            "online",
            "invoking OpenMinion verdict agent",
            config=args.config,
            agent_id=args.agent_id,
            session_id=session_id,
        )
        try:
            verdict = review_request(
                request,
                policy=policy,
                rules=rules,
                config_findings=config_findings,
                config_path=args.config,
                agent_id=args.agent_id,
                session_id=session_id,
                quirklog=quirklog,
                spent_today=args.spent_today,
                spent_lifetime=args.spent_lifetime,
            )
        except Exception as exc:  # noqa: BLE001
            exception_type = _safe_exception_type(exc)
            quirklog.record(
                "provider_error",
                "agent run failed",
                error_type=exception_type,
            )
            print(f"agent run failed: {exception_type}", file=sys.stderr)
            print(
                "Check your OpenMinion provider config (openminion doctor --check-turn), "
                "or use --offline for the zero-secret path.",
                file=sys.stderr,
            )
            baseline = getattr(exc, "baseline", None)
            verdict = _failure_verdict(exc, baseline)
            verdict["_run"] = {"mode": "model", "failed": True}
            verdict["_provenance"] = build_provenance(
                request=request,
                policy=policy,
                rules=rules,
                spent_today=args.spent_today,
                spent_lifetime=args.spent_lifetime,
                session_id=session_id,
                baseline_reason=(baseline or {}).get("reason"),
                attempt=None,
                tool_proof={"verified": False},
            )
            _write_quirklog(quirklog, args.quirk_log)
            if args.artifacts_dir:
                facts = {
                    "decision": verdict["decision"],
                    "reason": verdict["reason"],
                    "risk_score": verdict["risk_score"],
                    "evidence": verdict["evidence"],
                    "baseline_reason": verdict["reason"],
                    "model_reason": None,
                }
                _write_artifacts(
                    args.artifacts_dir,
                    facts=facts,
                    verdict=verdict,
                    request=request,
                )
            try:
                _emit(verdict, args.out)
            except OSError as exc:
                print(
                    "could not write verdict output: "
                    f"{type(exc).__name__}",
                    file=sys.stderr,
                )
            return 1
        facts = {
            "decision": verdict.get("baseline_decision", verdict["decision"]),
            "reason": verdict.get("reason", ""),
            "risk_score": verdict.get("risk_score", 0),
            "evidence": verdict.get("evidence", []),
            "baseline_reason": verdict.get("reason", ""),
            "model_reason": verdict.get("model_reason"),
        }

    _write_quirklog(quirklog, args.quirk_log)
    if args.artifacts_dir and not _write_artifacts(
        args.artifacts_dir,
        facts=facts,
        verdict=verdict,
        request=request,
    ):
        return 1
    try:
        _emit(verdict, args.out)
    except OSError as exc:
        print(f"could not write verdict output: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
