"""Quirk log — record every OpenMinion SDK behavior we observe.

The hackathon asks for a "Building Blocks Tested" note and a "What We Learned"
note. Rather than hand-writing those from memory, Warden records each SDK event
(cold start, provider error, schema/retry, tool-call counts, session behavior,
run-inspection metadata) into a structured log as it happens.

The log is written as both JSON (machine-readable evidence) and a Markdown
summary (paste-ready for the submission).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any


@dataclass
class QuirkEvent:
    category: str
    summary: str
    detail: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)


class QuirkLog:
    """Collects :class:`QuirkEvent` records and renders them."""

    def __init__(self) -> None:
        self.events: list[QuirkEvent] = []

    def record(self, category: str, summary: str, **detail: Any) -> None:
        self.events.append(QuirkEvent(category=category, summary=summary, detail=detail))

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_count": len(self.events),
            "events": [
                {
                    "category": event.category,
                    "summary": event.summary,
                    "detail": event.detail,
                    "ts": event.ts,
                }
                for event in self.events
            ],
        }

    def write(self, base_path: str) -> None:
        """Write ``<base_path>.json`` and ``<base_path>.md``."""

        with open(f"{base_path}.json", "w", encoding="utf-8") as handle:
            json.dump(self.to_dict(), handle, indent=2, sort_keys=True)

        lines = ["# Warden — SDK quirk log", ""]
        lines.append(f"Recorded {len(self.events)} event(s).")
        lines.append("")
        for event in self.events:
            lines.append(f"## [{event.category}] {event.summary}")
            if event.detail:
                lines.append("```json")
                lines.append(json.dumps(event.detail, indent=2, sort_keys=True, default=str))
                lines.append("```")
            lines.append("")
        with open(f"{base_path}.md", "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))

    def summary(self) -> str:
        return f"{len(self.events)} quirk event(s) recorded"