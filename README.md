# Warden — Automated Security & Policy Guard Agent

**Cortensor Hackathon #5 · OpenMinion 0.1 Python SDK**
Team: Trestle DeFi · Repo: `github.com/Trestle-DeFi/warden`

> Deterministic checks. Reasoned verdicts.

Warden inspects a proposed agent action (a payment, an API call, a file op — any
"request") in two layers:

1. **Deterministic layer (pure Python, zero deps, zero secrets).** Schema
   validation, pattern scanning, and policy/mandate evaluation run as plain
   functions. Same input → same verdict, every time, on a bare `python3`.
2. **Reasoning layer (OpenMinion 0.1).** A tool-calling agent runs those
   deterministic checks as tools, then returns a **structured verdict**
   (`ALLOW` / `DENY` / `ESCALATE`) with evidence and a 0–100 risk score. Every
   run is inspectable via session/run metadata, and every SDK quirk is logged.

This is the AgentShield "mandate" idea reframed: an agent's authority is bounded
by a policy (per-action / daily / lifetime caps, allowlist, allowed currencies,
dangerous-pattern rules), and the bound is enforced by deterministic code — the
model only *reasons over* evidence it must first gather from tools.

---

## Quick start — zero-secret, reproducible in under a minute

No install, no API key, no network. Requires only `python3` (3.11+).

```bash
cd warden
python3 -m warden.run --request examples/request_over_cap.json --offline
```

Output (deterministic):

```json
{
  "decision": "DENY",
  "risk_score": 40,
  "reason": "1 policy/pattern violation(s); first: amount exceeds per-action cap",
  "evidence": [
    { "check": "policy", "severity": "ERROR",
      "message": "amount exceeds per-action cap",
      "detail": "amount=60.0 cap=50.0" }
  ],
  "baseline": true
}
```

Try the other fixtures — each exercises a different check:

| Fixture | Expected | Check exercised |
| --- | --- | --- |
| `request_legit.json` | `ALLOW` (risk 0) | all pass |
| `request_over_cap.json` | `DENY` (risk 40) | per-action cap |
| `request_unlisted_recipient.json` | `DENY` (risk 40) | allowlist |
| `request_bad_pattern.json` | `DENY` (risk 40) | pattern scanner (`eval(`) |
| `request_bad_schema.json` | `ESCALATE` (risk 80) | schema validation |

Run the whole thing (offline always; model path if configured):

```bash
bash demo/demo.sh
```

Run the tests (only needs `pytest`):

```bash
python3 -m pytest -q      # 7 passed
```

---

## Lightweight web UI (zero dependencies)

A stdlib-only local UI for reviewers — pick a fixture or paste a request, choose
the deterministic or model path, and see the verdict, evidence, and live quirk log:

```bash
python3 -m warden.ui                    # opens http://127.0.0.1:8765
python3 -m warden.ui --port 9000        # custom port
# model mode:
python3 -m warden.ui --config "$HOME/.openminion/agents.json" --agent-id default
```

No build step, no third-party packages. The offline path works with zero secrets.

---

## Host the demo on GitHub Pages

GitHub Pages serves **static files only** — it cannot run the Python server
(`warden.ui`), so the live model path stays local. The deterministic guard,
however, is ported to browser JavaScript in `docs/` and runs entirely client-side:

- `docs/index.html` — static UI (fixtures + editable request + verdict + evidence)
- `docs/warden.js` — dependency-free JS port of `warden/checks/*` (verified to match the Python output on all fixtures)

**Enable it:** repo → **Settings → Pages → Build and deployment → Deploy from a branch → `main` → `/docs`**. Your demo is then at:

```
https://trestle-defi.github.io/warden/
```

The model-backed path is shown as a note in the static UI with the local command:

```bash
python3 -m warden.ui --config "$HOME/.openminion/agents.json" --agent-id default
```

---

## Model-backed run (OpenMinion 0.1)

The deterministic path above is the reviewer-reproducible baseline. To exercise
the **reasoning agent** (tool-calling + structured output + sessions + run
inspection) you need a configured OpenMinion provider. Any one of these works.

### Option A — hosted provider (OpenAI / OpenRouter / Cortensor / Groq / Cerebras)

```bash
python3 -m pip install openminion          # 0.1.x
openminion setup --no-chat                 # writes ~/.openminion/agents.json
openminion doctor --check-turn             # verify the provider connects

export OPENMINION_CONFIG="$HOME/.openminion/agents.json"
python3 -m warden.run \
  --request examples/request_over_cap.json \
  --config "$OPENMINION_CONFIG" \
  --agent-id default \
  --quirk-log /tmp/warden-quirk
```

### Option B — local model (Ollama, no API key)

```bash
ollama pull llama3.1                     # or any tool-capable local model
openminion setup --no-chat                 # choose the ollama provider + model
openminion doctor --check-turn
python3 -m warden.run --request examples/request_legit.json \
  --config "$OPENMINION_CONFIG" --agent-id default
```

### Option C — wiring smoke test with the built-in `echo` provider

`echo` needs no secrets and proves the runtime loads and runs, but it **cannot**
do tool calls or structured output (it returns your prompt verbatim). Use it to
confirm the agent layer is wired, then switch to a real model for the verdict:

```bash
cat > /tmp/warden-echo.json <<'JSON'
{ "default_agent": "echo", "agents": { "echo": { "name": "echo", "provider": "echo" } } }
JSON

python3 -m warden.run --request examples/request_over_cap.json \
  --config /tmp/warden-echo.json --agent-id echo
# -> AgentOutputValidationError (expected): echo has no structured output.
#    The quirk log records the raw_text and the one retry.
```

The verdict JSON shape is identical across all paths (`decision`, `reason`,
`risk_score`, `evidence`, `agent`, `action`); the model path adds a `_run`
block of run-inspection metadata and sets `baseline: false`.

---

## Architecture

| Layer | File | Role |
| --- | --- | --- |
| Schema check | `warden/checks/schema.py` | Is the request well-formed enough to evaluate? |
| Pattern scanner | `warden/checks/pattern.py` | Regex rules over `payload`/`recipient`/… (`eval(`, secrets, injection) |
| Policy / mandate | `warden/checks/policy.py` | Per-action / daily / lifetime caps, allowlist, currencies |
| Composer | `warden/checks/compose.py` | Folds findings → baseline verdict + risk score |
| Agent | `warden/agent.py` | OpenMinion tools, forced first tool call, `Verdict` structured output, retry |
| Quirk log | `warden/quirks.py` | Records every SDK behavior as JSON + Markdown |
| CLI | `warden/run.py` | `--offline` (zero-secret) or model-backed |

### The loop

```
request JSON
   │
   ├─ offline ─────────────► schema → pattern → policy → baseline verdict
   │
   └─ model-backed: OpenMinion agent
        forced tool: run_all_checks(request)   ← deterministic evidence
        optional tool: describe_policy()
        model reasons over evidence
        structured output: Verdict{decision, reason, risk_score, evidence}
        result.metadata → run inspection → quirk log
```

---

## Building Blocks Tested

Exercised against **openminion 0.1.25** (Python 3.12). Each item was run, not
just imported; raw evidence is regenerated into `quirk-*.json` / `quirk-*.md` by
the commands below and curated in [`QUIRKS.md`](QUIRKS.md).

| Building block | How Warden uses it | Result |
| --- | --- | --- |
| **Tools** | `run_all_checks`, `describe_policy` via `@tool(min_scope="READ_ONLY", idempotent=True)` | Registered and exposed to the model |
| **Tool-calling** | `forced_tools=["run_all_checks"]` forces evidence-gathering first | Forced list accepted; with `echo`, `tool_calls_count=0` (echo emits no tool calls) |
| **Structured output** | `output_type=Verdict` (pydantic) | Real models validate; `echo` raises `AgentOutputValidationError` with `raw_text` |
| **Sessions** | one `session_id` per review | `session_id`/`thread_id` returned in metadata |
| **Run inspection** | harvest `result.metadata` | `run_id`, `request_id`, `execution_id`, `thread_id`, `run_state`, token/step counts |
| **Schema / retry** | catch `AgentOutputValidationError`, retry once stricter | Retry path verified with `echo` |

Reproduce the evidence:

```bash
python3 -m warden.run --request examples/request_over_cap.json --offline --quirk-log /tmp/q-offline
python3 -m warden.run --request examples/request_over_cap.json --config /tmp/warden-echo.json --agent-id echo --quirk-log /tmp/q-echo
```

---

## What We Learned

Actionable feedback for the OpenMinion/Cortensor team (details + repro in
[`QUIRKS.md`](QUIRKS.md)):

1. **`echo` is a wiring smoke test, not a model.** It returns the last user
   message verbatim (prefixed with the agent name, e.g. `"echo: …"`), emits no
   tool calls, and has no memory. Good for "does it load", useless for
   tool-calling/structured output. *Suggest:* a `mock` provider that returns a
   schema-valid `Verdict` and a canned tool call, so the full loop is testable
   with zero secrets.
2. **Structured-output failure surfaces as `AgentOutputValidationError` with a
   `raw_text` attribute** — exactly what a retry loop needs. The message embeds
   the pydantic error. *This worked well; keep `raw_text` stable.*
3. **Cold start is ~2.6 s; warm turns ~0.37 s** (echo, first vs. second
   `Agent.run`). Budget for cold start in demos.
4. **`result.metadata` values are strings**, even numeric ones
   (`tool_calls_count="0"`, `llm_calls_count="4"`). *Suggest:* typed metadata or
   a documented `as_dict()` with numbers preserved.
5. **`metadata["model"]` reports `"brain-orchestrator"`, not the provider
   model** (`provider="echo"`). Useful to know when logging which model ran.
6. **Forced tools + a model that can't call tools terminates with
   `tool_loop_termination_reason="model_final"` and `tool_calls_count=0`** — the
   run still "succeeds" but skips the tool. *Suggest:* a distinct
   `forced_tool_not_called` reason so callers can detect it.
7. **Sessions don't imply memory.** Two turns on one `session_id` with `echo`
   don't recall prior content. Fine, but worth documenting that continuity ≠
   recall without a memory backend.

---

## Demo script (under 3 minutes)

1. `bash demo/demo.sh` — five offline verdicts in seconds (zero secrets).
2. Point at `request_over_cap.json` → `DENY`, show the `policy` evidence.
3. Point at `request_bad_pattern.json` → `DENY`, show the `pattern` evidence.
4. Run the model-backed path (Option A/B) on the same request → agent returns
   the **same** `DENY` via structured `Verdict`, `baseline: false`, plus a
   `_run` metadata block.
5. Show the quirk log (`quirk-*.md`) — the Building Blocks / What We Learned
   evidence, generated live.

---

## Project layout

```
warden/
├── README.md
├── QUIRKS.md                # curated Building Blocks Tested / What We Learned
├── requirements.txt         # openminion (agent path only) + pytest
├── pyproject.toml
├── policy/
│   ├── policy.json          # caps, allowlist, currencies (the "mandate")
│   └── rules.json           # pattern rules
├── warden/
│   ├── checks/              # pure-Python deterministic layer (no deps)
│   │   ├── schema.py  pattern.py  policy.py  compose.py
│   ├── agent.py             # OpenMinion 0.1 agent (tools, structured output, retry)
│   ├── quirks.py            # SDK quirk logger
│   ├── ui.py                # lightweight stdlib web UI (python -m warden.ui)
│   └── run.py               # CLI: --offline | model-backed
├── examples/                # 5 request fixtures
├── tests/                   # pytest (7 tests)
├── docs/                    # static GitHub Pages demo (index.html + warden.js)
└── demo/demo.sh
```

---

## Judging criteria mapped (Cortensor #5)

| Criterion | Weight | How Warden addresses it |
| --- | --- | --- |
| Working functionality & useful outcome | 25% | Deterministic guard + agent verdict on real requests; 5 fixtures, 7 tests |
| Meaningful OpenMinion SDK usage | 20% | Tools, forced tool-calling, structured output, sessions, run inspection, retry |
| Reproducibility & demo quality | 20% | Zero-secret `--offline` path + `demo.sh` + recorded quirk logs |
| Building-block findings & feedback | 25% | `QUIRKS.md` with 7 concrete, reproduced findings + fix suggestions |
| Relevance to Cortensor builder workflows | 10% | A reusable guard pattern (policy + tools + verdict) other builders can fork |

## Ground rules

- Built during the event window; public open-source repo at submission.
- OpenMinion 0.1 is a meaningful part of the runtime (agent path).
- No secrets in the repo; the deterministic path needs none, and the model path
  reads credentials only from environment/OpenMinion config.
- AI-assisted development is allowed; the deterministic layer is fully
  explainable and the agent only reasons over tool-produced evidence.

## License

MIT