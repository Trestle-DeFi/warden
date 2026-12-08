# Warden — Building Blocks Tested and What We Learned

This note records reproducible OpenMinion 0.1.25 behavior encountered while
building Warden. The runtime dependency is pinned to `openminion==0.1.25`.

The **echo** provider was used to probe the SDK without credentials. It is a
wiring smoke test only: it cannot call tools and cannot produce a valid
structured Warden verdict. A successful model-backed run still requires a
configured tool-capable provider.

---

## Building Blocks Tested

| Building block | API used | Outcome |
| --- | --- | --- |
| Tools | `@tool(min_scope="READ_ONLY", idempotent=True)` on `run_all_checks`, `describe_policy`, and `submit_verdict` | Registered and exposed as read-only tools |
| Forced tool-calling | `Agent(tools=[...], forced_tools=["run_all_checks"])` | Forced list accepted by the runtime; the evidence tool fired on every live run |
| Structured output | typed tool arguments (`submit_verdict(decision, reason)`) validated by the SDK's generated Pydantic args model | Verdict arrives structured and provider-independent; see finding 11 on why `output_type` is not used |
| Sessions | `Agent(session_id=...)` | `session_id` and `thread_id` appear in run metadata |
| Run inspection | `result.metadata` | Run, provider, session, timing, and tool counters harvested into the quirk log |
| Schema / retry | catch `AgentOutputValidationError` and retry once | Retry path implemented and covered by tests |

Warden adds a post-run integrity gate on top of the SDK. A successful model
response is accepted only when all of the following are true:

1. the agent called the bound `run_all_checks` tool;
2. the bound tool recorded successful proof;
3. the runtime tool result exactly matches the canonical deterministic baseline
   digest;
4. the runtime metadata shows a successful `submit_verdict` call;
5. the structured model decision matches the deterministic baseline decision.

The model can explain a decision. It cannot turn `DENY` or `ESCALATE` into
`ALLOW`.

---

## 1. `echo` is a wiring smoke test, not a model

The built-in echo provider returns the last user message, usually prefixed by
the agent name, and emits no tool calls:

```text
tool_calls_count             = '0'
tool_loop_termination_reason = 'model_final'
```

It also cannot return the required structured verdict. This is useful for
confirming that configuration and imports load, but it cannot validate the
full Warden enforcement loop.

**Suggestion:** provide a zero-secret `mock` provider that can return a canned
tool result and a schema-valid `Verdict`. That would let contributors test the
complete tools → structured output → integrity gate → enforcement path without
provider credentials.

Reproduce:

```bash
printf '%s\n' \
  '{ "default_agent":"echo","agents":{"echo":{"name":"echo","provider":"echo"}} }' \
  > /tmp/warden-echo.json

python3 -m warden.run --request examples/request_over_cap.json \
  --config /tmp/warden-echo.json --agent-id echo --quirk-log /tmp/q-echo
```

The CLI fails closed and returns exit code `1`. That is expected for `echo`.

## 2. Structured-output failure is catchable and carries `raw_text`

Malformed model output raises `AgentOutputValidationError` with a `.raw_text`
attribute. The stable attribute gives Warden a precise retry hook.

Warden does **not** log the raw text. It records only the exception type, raw
text length, and SHA-256 digest. This avoids copying a provider response or
secret into quirk logs.

**Suggestion:** keep `raw_text` stable, and document that applications should
treat it as sensitive and redact it before persistence.

## 3. Forced tools need a caller-side success check

With `echo`, a forced tool can be skipped while the overall run still reports
success. A successful SDK run therefore does not prove that the tool ran.

Warden rejects this case. It requires successful proof from the bound tool and
compares the runtime's returned tool content against the exact deterministic
baseline digest.

**Suggestion:** add a distinct termination reason such as
`forced_tool_not_called`, or expose per-tool execution status in metadata.

## 4. `result.metadata` values are strings

Observed metadata includes string-valued counters such as:

```text
tool_calls_count = '0'
llm_calls_count  = '4'
```

Warden parses counters defensively and ignores malformed values rather than
trusting them for enforcement.

**Suggestion:** provide typed metadata or a documented conversion helper.

## 5. `metadata["model"]` may name the orchestrator, not the provider model

The echo run reported `provider='echo'` and `model='brain-orchestrator'`. When
recording which model actually ran, log both fields and do not assume
`metadata["model"]` is the provider model.

## 6. `tool_results` is a JSON string in OpenMinion 0.1.25

The inspected runtime stored `result.metadata["tool_results"]` as a JSON-encoded
string rather than a Python list. Individual entries included fields such as:

```text
name, tool_name, ok, verified, content, data, error, call_id, source
```

Warden accepts both a decoded list and the JSON-string form. It also accepts
the function result in `content` or in `data.content` / `data.output` /
`data.result`, while always comparing against the canonical baseline digest.

**Suggestion:** document the exact `tool_results` encoding and provide a typed
accessor. SDK consumers otherwise need to know both representations.

## 7. Sessions do not imply memory

Reusing a `session_id` does not by itself guarantee recall. Continuity of the
session identifier is not the same as a persistent memory backend.

**Suggestion:** document the distinction between session continuity and model
memory, and state which providers persist conversation state.

## 8. Context propagation must be verified under concurrency

OpenMinion 0.1.25 uses `contextvars.copy_context()` around parallel tool work
and propagates context through `asyncio.to_thread()`. Warden's evidence tools
still use an explicit `ContextVar` binding because that behavior is part of
its security boundary, not merely an SDK convenience.

Warden's tests run two reviews concurrently and verify that:

- each thread sees only its own bound request and proof;
- each tool result matches its own baseline;
- the binding is cleared after success and failure.

**Suggestion:** SDK documentation should explicitly describe context behavior
for threaded and parallel tool execution.

## 9. Cold start and warm-turn latency differ substantially

The observed echo probe measured roughly 2.6 seconds for a cold run and about
0.37 seconds for a warm turn. Latency depends on provider and environment, but
the difference is large enough to matter in a timed demo.

**Suggestion:** document cold-start expectations and provide an optional warm-up
or health-check command.

## 10. `setup` writes the config somewhere the docs do not predict, and the
agent id is not `default`

Running the non-interactive setup in a fresh directory printed:

```text
Configuration saved at <cwd>/.openminion/agents.json (provider: Ollama)
```

The getting-started guide says setup writes `~/.openminion/agents.json`. The
path depends on where the command runs, so always read the "Configuration
saved at ..." line instead of assuming a path.

The generated config names its agent profile `openminion` and leaves
`default_agent` unset, so an agent id of `default` fails with
`UnknownProfileError`:

```text
$ python3 -m warden.run --request examples/request_over_cap.json \
    --config .openminion/agents.json --agent-id default
agent run failed: UnknownProfileError
```

Omitting `--agent-id` lets the SDK resolve the config's `default_agent` and
falls back to the only configured profile, which is the portable choice for
scripts.

**Suggestion:** state the resolved config path and the profile id in the
setup output, and make the documented default explicit. Tracked upstream as
[#976](https://github.com/openminion/openminion/issues/976).

---

## 11. `output_type` is coerced from reply text, and a wrapped reply loses the run metadata

`Agent(output_type=...)` is documented as structured output, but in
OpenMinion 0.1.25 it is applied as a post-turn coercion of the reply *string*
(`openminion/api/agent.py`, `_coerce_output`). Two consequences showed up on a
real provider:

**a. The reply is not the model's raw answer.** The runtime wraps the response
with the agent name and appends trailer blocks
(`services/brain/post_execution/postprocess_response.py`):

```text
openminion: Decision: DENY. Reason: Amount exceeds per-action cap. Risk score: 40.
```

The SDK's `_extract_json_object` fallback recovers a JSON object from prose,
but it cannot recover a decision expressed only as prose. The result was
`AgentOutputValidationError` on every attempt for some models, and a valid
structured response for others — the same code path, two different outcomes,
depending on the provider's formatting.

**b. A validation failure discards the run metadata.** `_coerce_output` raises
before `AgentRunResult` is built, so `result.metadata` never becomes
available. For a caller that must *prove* the model used its tools, that is
the worst possible ordering: the run that failed to parse is exactly the run
whose tool evidence you can no longer inspect.

Reproduced with two tool-capable Groq models (`openai/gpt-oss-120b` and
`qwen/qwen3.8-27b`), both of which produced a prose reply for the verdict:

```text
AgentOutputValidationError: 1 validation error for Verdict
  Invalid JSON: expected value at line 1 column 1
  [input_value='openminion: Decision: DE...on cap. Risk score: 40.']
```

**Our workaround.** The model returns its verdict through a typed
`submit_verdict(decision, reason)` tool instead. The SDK generates a
Pydantic args model for the tool signature and validates the model's arguments
against it, so the decision stays structured; the runtime metadata survives;
and the caller can require that the verdict actually crossed the tool channel.
`submit_verdict` also refuses to record a decision until `run_all_checks` has
produced the bound evidence, which makes "the model decided without reading
the evidence" impossible rather than merely unlikely.

After the change, all three decision paths were verified live against Groq
(`openai/gpt-oss-20b`) with `tool_proof.run_all_checks_ok=true` and
`tool_calls_count=2`.

**Suggestion:** expose the structured output schema as a generated tool (or
return the coerced output alongside the metadata on validation failure), so a
caller can both validate a structured response and inspect the run that
produced it. Related upstream context: [#933](https://github.com/openminion/openminion/issues/933).

---

## 12. A successful tool result carries the return value under `data.data`

The `tool_results` entries in `result.metadata` do not put a successful tool's
return value in `content`; `content` is the generic string
`"Tool executed successfully"`. The function's actual return value is one
level deeper, under `data.data`:

```json
{
  "call_id": "8re2nnq81",
  "content": "Tool executed successfully",
  "data": {"data": "{\"action\":\"transfer\",\"decision\":\"DENY\", ...}"},
  "ok": true,
  "source": "native",
  "tool_name": "run_all_checks",
  "verified": true
}
```

Warden accepts `content`, `data.data`, `data.content`, `data.output`, and
`data.result`, then requires one of them to match the exact canonical
baseline digest. Accepting the shapes is safe; a generic status string can
never satisfy the digest check, so a successful call to a *different* tool
cannot stand in for the evidence.

---

## 13. `metadata["model"]` is a fixed placeholder, not the provider model id

The run metadata always reports the same value for `model`:

```json
{
  "provider": "groq",
  "model": "brain-orchestrator"
}
```

This is hardcoded in the SDK
(`services/brain/post_execution/postprocess_metadata.py`, line 80:
`"model": "brain-orchestrator"`). It does not change with the configured
provider or model, so an audit artifact built from `result.metadata` cannot
tell you which model actually served the turn.

The `provider` field *is* real — it reports `groq` correctly — so only the
model identifier is affected.

**Our workaround.** Warden reads the configured model id from the OpenMinion
config file and records it in the provenance as `model_id`, next to the
runtime's `provider` field:

```json
{
  "provider": "groq",
  "model_id": "openai/gpt-oss-20b"
}
```

The config is parsed directly instead of through `APIRuntime`, because
building a runtime requires a provider credential while the configuration
itself is perfectly readable without one. A missing, unreadable, or
unparseable config degrades to `model_id: null`; it never fails the review.

**Suggestion:** put the resolved provider model id into the run metadata
alongside the provider name, so downstream audit tools do not have to
re-derive it from the configuration.

---

## 14. The Groq setup preset ships a model id that 404s for most accounts

`openminion setup --no-chat --provider groq` writes a Groq preset whose model id
is `llama-3.3-70b-versatile`:

```json
"groq": {
  "api_key": "",
  "api_key_env": "GROQ_API_KEY",
  "base_url": "https://api.groq.com/openai/v1",
  "model": "llama-3.3-70b-versatile",
  "tool_call_strategy": "hybrid"
}
```

On an account without access to that model, the first real turn fails with:

```text
PROVIDER_ERROR: ... groq request failed with HTTP 404: The model
`llama-3.3-70b-versatile` does not exist or you do not have access to it.
```

Two things make this hard to diagnose:

1. `setup` prints `Connection not tested; no provider request was made.`, so
   the broken preset looks successful until a real turn runs.
2. The 404 is then retried as a transient error (3 attempts), so the failure
   takes ~3 requests before it surfaces.

`openminion doctor --check-turn` is what actually surfaces the 404, with the
provider request id in the message.

**Our workaround.** The account's available models were listed directly
(`GET https://api.groq.com/openai/v1/models`) and the preset was pointed at a
model the account can reach:

```json
"groq": { "model": "openai/gpt-oss-20b" }
```

With that change the same preset produced a fully verified run
(`tool_proof.run_all_checks_ok=true`, `tool_calls_count=2`).

**Suggestion:** `setup` should validate the preset model against the provider
before writing the config (or at least warn that the connection was not tested),
and a 404 should not be treated as retryable. Related upstream context:
[#1019](https://github.com/openminion/openminion/issues/1019).

---

## 15. A turn that exceeds `chat_turn_timeout_seconds` dies as a bare `CancelledError`

The default runtime budget allows 90 s per chat turn:

```json
"runtime": {
  "chat_turn_timeout_seconds": 90.0,
  "brain_turn_timeout_seconds": 300
}
```

A reasoning model (`openai/gpt-oss-20b`) needed ~78 s for the *successful*
turn, and the failing path needed longer. When the turn is cancelled the
caller only sees:

```text
agent run failed: CancelledError
```

with no indication that it was a timeout, no elapsed-time budget, and no
pointer to `chat_turn_timeout_seconds`. A second warning is logged from a
different layer:

```text
WARNING openminion.modules.brain.loop.tools.transcript:
event=brain.tool_transcript.recovery_failed ... error_type=ProgrammingError
```

That second warning is a *symptom*: the late worker tries to recover the
interrupted tool transcript against a closed SQLite connection.

**Our workaround.** Raise the turn budget before the model path is used:

```json
"runtime": {
  "chat_turn_timeout_seconds": 600.0,
  "brain_turn_timeout_seconds": 900
}
```

With the raised budget the same command completed normally
(`run_state=completed`, `turn_duration_ms=77975`).

**Suggestion:** raise a `TurnTimeoutError` (with the configured budget and the
elapsed time) instead of a bare `CancelledError`, and include the timeout
setting in the message so the fix is discoverable. Related upstream context:
[#889](https://github.com/openminion/openminion/issues/889),
[#945](https://github.com/openminion/openminion/issues/945),
[#953](https://github.com/openminion/openminion/issues/953).

---

## Reproducing the evidence

```bash
# Deterministic path: no secrets and no network
python3 -m warden.run --request examples/request_over_cap.json \
  --offline --quirk-log /tmp/q-offline

# SDK wiring smoke test: expected to fail closed because echo cannot use tools
printf '%s\n' \
  '{ "default_agent":"echo","agents":{"echo":{"name":"echo","provider":"echo"}} }' \
  > /tmp/warden-echo.json
python3 -m warden.run --request examples/request_over_cap.json \
  --config /tmp/warden-echo.json --agent-id echo --quirk-log /tmp/q-echo

# Full model path: requires a configured tool-capable provider
# (run "openminion setup --no-chat --provider <id>" and use the path it prints)
python3 -m warden.run --request examples/request_over_cap.json \
  --config .openminion/agents.json \
  --quirk-log /tmp/q-model
```

Each command writes `/tmp/q-*.json` and `/tmp/q-*.md`. Provider exception
messages and raw model output are not persisted.

---

## Related upstream reports (not first-filed by us)

Several observations above are already tracked in the OpenMinion repository.
We cite them so the findings are attributed correctly rather than presented as
original discoveries:

| Observation | Upstream report |
| --- | --- |
| `echo` provider completes "successfully" without calling tools | [#808](https://github.com/openminion/openminion/issues/808) |
| `forced_tools` can end a turn with 0 tool calls | [#909](https://github.com/openminion/openminion/issues/909) |
| `forced_tools` is silently not enforced on Ollama | [#724](https://github.com/openminion/openminion/issues/724) |
| Mock brain needs an undocumented `tool <name> <json-args>` form | [#934](https://github.com/openminion/openminion/issues/934), docs PR [#994](https://github.com/openminion/openminion/pull/994) |
| Structured-output failures do not state that tool side effects are not rolled back | [#933](https://github.com/openminion/openminion/issues/933) |
| `setup --provider --no-chat` writes `./.openminion/agents.json` while the getting-started guide says `~/.openminion/agents.json` | [#976](https://github.com/openminion/openminion/issues/976) |
| Groq setup preset ships `llama-3.3-70b-versatile`, which 404s for most accounts and is then retried as transient | [#1019](https://github.com/openminion/openminion/issues/1019) |
| A turn that exceeds `chat_turn_timeout_seconds` surfaces as a bare `CancelledError` with no budget context | [#945](https://github.com/openminion/openminion/issues/945), [#953](https://github.com/openminion/openminion/issues/953) |
| After a turn timeout, the late worker runs tool transcript recovery on a closed SQLite connection (`recovery_failed`, `error_type=ProgrammingError`) | [#889](https://github.com/openminion/openminion/issues/889) |

What we add on top is the **caller-side integrity gate**: a pattern any
OpenMinion consumer can copy — bind the tool to the review context, require
successful tool proof, compare the returned evidence against an independently
computed digest, return the decision through a typed tool so it stays
verifiable, and enforce the deterministic decision. The pattern is
described in [README.md](README.md#how-it-works) and implemented in
[`warden/agent.py`](warden/agent.py).
