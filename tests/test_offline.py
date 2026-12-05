"""End-to-end offline runner test — the zero-secret reproducible path."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from warden.run import main  # noqa: E402

_ROOT = Path(__file__).resolve().parents[1]


def _run(request: str, tmp_path: Path) -> dict:
    out = tmp_path / "verdict.json"
    quirk = tmp_path / "quirk"
    code = main(
        [
            "--request",
            str(_ROOT / "examples" / request),
            "--offline",
            "--out",
            str(out),
            "--quirk-log",
            str(quirk),
        ]
    )
    assert code == 0
    assert quirk.with_suffix(".json").exists()
    return json.loads(out.read_text())


def test_offline_legit(tmp_path: Path):
    verdict = _run("request_legit.json", tmp_path)
    assert verdict["decision"] == "ALLOW"
    assert verdict["_run"]["mode"] == "offline"


def test_offline_denies_over_cap(tmp_path: Path):
    verdict = _run("request_over_cap.json", tmp_path)
    assert verdict["decision"] == "DENY"
    assert any(e["check"] == "policy" for e in verdict["evidence"])