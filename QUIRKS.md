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
| Tools | `@tool(min_scope="READ_ONLY", idempotent=True)` on `run_all_checks` and `describe_policy` | Registered and exposed as read-only tools |
| Forced tool-calling | `Agent(tools=[...], forced_tools=["run_all_checks"])` | Forced list accepted by the runtime |
| Structured output | `Agent(output_type=Verdict)` | Validated on successful model responses; invalid responses raise `AgentOutputValidationError` |
| Sessions | `Agent(session_id=...)` | `session_id` and `thread_id` appear in run metadata |
| Run inspection | `result.metadata` | Run, provider, session, timing, and tool counters harvested into the quirk log |
| Schema / retry | catch `AgentOutputValidationError` and retry once | Retry path implemented and covered by tests |

Warden adds a post-run integrity gate on top of the SDK. A successful model
response is accepted only when all of the following are true:

1. the agent called the bound `run_all_checks` tool;
2. the bound tool recorded successful proof;
3. the runtime tool result exactly matches the canonical deterministic baseline
   digest;
4. the structured model decision matches the deterministic baseline decision.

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
python3 -m warden.run --request examples/request_over_cap.json \
  --config "$HOME/.openminion/agents.json" --agent-id default \
  --quirk-log /tmp/q-model
```

Each command writes `/tmp/q-*.json` and `/tmp/q-*.md`. Provider exception
messages and raw model output are not persisted.
