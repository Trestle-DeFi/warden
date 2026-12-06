#!/usr/bin/env bash
# Warden demo — deterministic path always runs; model path runs if configured.
# Zero secrets required for the deterministic path.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1

PY="${PYTHON:-python3}"
QUIRK_DIR="$(mktemp -d)"
echo "== Warden demo =="
echo "quirk logs -> $QUIRK_DIR"
echo

run_offline () {
  local name="$1"
  echo "-- offline: $name"
  "$PY" -m warden.run --request "examples/$name" --offline \
      --quirk-log "$QUIRK_DIR/$name" | "$PY" -c 'import sys,json; v=json.load(sys.stdin); print("   decision=%s risk=%s" % (v["decision"], v["risk_score"]))'
}

for f in request_legit request_over_cap request_bad_pattern request_bad_schema request_unlisted_recipient; do
  run_offline "$f.json"
done

echo
echo "-- model-backed (OpenMinion) smoke test"
if "$PY" -c 'import openminion' 2>/dev/null; then
  if [ -n "${OPENMINION_CONFIG:-}" ]; then
    "$PY" -m warden.run --request examples/request_over_cap.json \
        --config "$OPENMINION_CONFIG" --agent-id "${OPENMINION_AGENT_ID:-default}" \
        --quirk-log "$QUIRK_DIR/online" || echo "   (online run failed; see quirk log)"
  else
    echo "   OPENMINION_CONFIG not set; skipping model-backed run."
    echo "   Set it to your agents.json to exercise tool-calling + structured output."
  fi
else
  echo "   openminion not installed; run: python -m pip install openminion"
fi

echo
echo "Done. Inspect quirk logs in $QUIRK_DIR (Building Blocks Tested / What We Learned)."