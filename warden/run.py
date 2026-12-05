"""Warden CLI — run the deterministic guard, or the OpenMinion verdict agent.

Offline (zero-secret, no network, no third-party packages)::

    python -m warden.run --request examples/request_over_cap.json --offline

Model-backed (needs a configured OpenMinion provider)::

    python -m warden.run --request examples/request_legit.json \
        --config ~/.openminion/agents.json --agent-id default

Both paths emit the same verdict JSON shape, so reviewers can reproduce the
deterministic result instantly and then verify the agent agrees.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checks import run_checks
from .quirks import QuirkLog

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_DEFAULT_POLICY = _ROOT / "policy" / "policy.json"
_DEFAULT_RULES = _ROOT / "policy" / "rules.json"


def _load_request(path: str):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _emit(verdict: dict, out_path: str | None) -> None:
    text = json.dumps(verdict, indent=2, sort_keys=True, default=str)
    print(text)
    if out_path:
        Path(out_path).write_text(text + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Warden — security & policy guard agent")
    parser.add_argument("--request", required=True, help="path to the request JSON")
    parser.add_argument("--offline", action="store_true", help="deterministic only; no OpenMinion")
    parser.add_argument("--config", default=None, help="OpenMinion config path (agents.json)")
    parser.add_argument("--agent-id", default=None, help="configured OpenMinion agent id")
    parser.add_argument("--session", default=None, help="session id (defaults to a fresh one)")
    parser.add_argument("--policy", default=str(_DEFAULT_POLICY))
    parser.add_argument("--rules", default=str(_DEFAULT_RULES))
    parser.add_argument("--spent-today", type=float, default=0.0)
    parser.add_argument("--spent-lifetime", type=float, default=0.0)
    parser.add_argument("--out", default=None, help="write verdict JSON here")
    parser.add_argument("--quirk-log", default=None, help="base path for quirk log (.json/.md)")
    args = parser.parse_args(argv)

    quirklog = QuirkLog()
    request = _load_request(args.request)
    session_id = args.session or f"warden-{abs(hash(args.request)) % 10**8}"

    if args.offline:
        quirklog.record(
            "offline",
            "deterministic mode: OpenMinion not invoked (zero-secret path)",
            request=args.request,
        )
        verdict = run_checks(
            request,
            policy_path=args.policy,
            rules_path=args.rules,
            spent_today=args.spent_today,
            spent_lifetime=args.spent_lifetime,
        )
        verdict["_run"] = {"mode": "offline"}
    else:
        try:
            from .agent import review
        except Exception as exc:  # noqa: BLE001
            quirklog.record("import", "failed to import OpenMinion agent layer", error=str(exc))
            print(
                "OpenMinion is not available. Install it with:\n"
                "  python -m pip install openminion\n"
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
            verdict = review(
                args.request,
                policy_path=args.policy,
                rules_path=args.rules,
                config_path=args.config,
                agent_id=args.agent_id,
                session_id=session_id,
                quirklog=quirklog,
                spent_today=args.spent_today,
                spent_lifetime=args.spent_lifetime,
            )
        except Exception as exc:  # noqa: BLE001
            quirklog.record("provider_error", "agent run failed", error=str(exc), type=type(exc).__name__)
            print(f"agent run failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            print(
                "Check your OpenMinion provider config (openminion doctor --check-turn), "
                "or use --offline for the zero-secret path.",
                file=sys.stderr,
            )
            _write_quirklog(quirklog, args.quirk_log)
            return 1

    _write_quirklog(quirklog, args.quirk_log)
    _emit(verdict, args.out)
    return 0


def _write_quirklog(quirklog: QuirkLog, base: str | None) -> None:
    if base:
        quirklog.write(base)
    else:
        print(f"[{quirklog.summary()}]", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())