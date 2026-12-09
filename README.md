# Warden — Automated Security & Policy Guard Agent

**Cortensor Hackathon #5 · OpenMinion 0.1 Python SDK**

Team: Trestle DeFi · Repository: `github.com/Trestle-DeFi/warden`

> Deterministic checks. Reasoned verdicts.

Warden is a **preflight verdict engine** for proposed agent actions. It checks a
request before execution and returns one of:

- `ALLOW` — all deterministic checks passed.
- `DENY` — a non-schema deterministic error was found.
- `ESCALATE` — the request is not evaluable, or a warning needs human review.

The caller must enforce Warden's verdict before executing the proposed action.
Warden does not execute payments, endpoint calls, file operations, or policy
changes itself.

## Demo video

**▶ [Warden demo — 3:44](https://trestle-defi.github.io/warden/warden-demo.mp4)**
(subtitles: [`warden-demo-captions.srt`](docs/subtitles/warden-demo-captions.srt))

The 3:44 video shows the guard contract, the zero-secret deterministic runs
(`DENY` / `ALLOW` / `ESCALATE`), the audit bundle, **the real model-backed run**
against Groq (`openai/gpt-oss-20b`) with its tool proof, the local and
deployed browser UIs, and the recap. It is also linked from the deployed demo
at <https://trestle-defi.github.io/warden/>.

> The published file was replaced when the narration was sped up to 1.6× and
> the video tightened from 4:02 to 3:44. If you downloaded an earlier copy,
> delete it and fetch it again — the duration is the quickest way to tell the
> builds apart.

Every frame of the video is a real capture, and all 33 captures are committed
under [`docs/screenshots/`](docs/screenshots/) with
[`docs/screenshots/index.md`](docs/screenshots/index.md) mapping each one to
its script segment. The video itself is rebuilt from those captures with
[`docs/build_demo_video.py`](docs/build_demo_video.py):

```bash
python3 docs/build_demo_video.py --min-seg 4.0
                                   # -> docs/warden-demo.mp4 + docs/warden-demo-captions.srt
```

The runtime follows the narration: `--min-seg` sets the minimum time a
capture stays on screen, and `--target-duration` can pin the total instead.
Lower `--min-seg` for a tighter cut, raise it for more reading time.

The narration is a voice clone: [`docs/clone_voice.py`](docs/clone_voice.py)
clones a voice sample with F5-TTS and writes one wav per narration line into
`voice/`, and the build uses those files when they exist (it falls back to the
offline `espeak-ng` synthesiser otherwise). The clone is post-processed with a
−3 semitone pitch shift and a −2 semitone formant shift, so the speaker's
original accent is not identifiable, and the speaking rate is 1.6×.

```bash
python3 docs/clone_voice.py --ref my-voice.wav --ref-text "…"
python3 docs/build_demo_video.py --min-seg 4.0
```

> **Subtitles.** The captions are burned into the picture at a small, readable
> font in a dedicated band at the bottom of the frame. The MP4 carries **no**
> embedded subtitle stream, and no subtitle file sits next to it in the
> published folder — a player would render either of those a second time in
> its own much larger font on top of the burned-in captions. (VLC and mpv
> auto-load a sidecar `.srt` that shares the video's basename, which is why
> the subtitle text lives in `docs/subtitles/` under a different name.) It is
> exported separately as
> [`docs/subtitles/warden-demo-captions.srt`](docs/subtitles/warden-demo-captions.srt).

> **Model license note.** The F5-TTS code is MIT-licensed, but the pretrained
> `SWivid/F5-TTS` weights are **CC BY-NC 4.0**. The cloned narration is used
> here for a non-commercial hackathon demo; confirm the licensing terms before
> any commercial distribution. The voice sample itself is private and is not
> committed.

## How it works

Warden uses two layers:

1. **Deterministic layer (pure Python, zero runtime dependencies).**
   Schema validation, secret/pattern scanning, and policy evaluation produce the
   authoritative verdict. The same request, policy, rules, and prior-spend state
   always produce the same result.
2. **OpenMinion reasoning layer (optional).** A tool-calling agent receives
   only bound deterministic evidence and returns a structured verdict through
   the `submit_verdict` tool. The model may explain the result, but it cannot
   weaken it. Warden rejects a verdict unless the agent successfully called the
   bound `run_all_checks` tool, the returned evidence exactly matches the
   deterministic baseline, and the model decision matches that baseline.

Decision precedence is fixed:

| Condition | Verdict |
| --- | --- |
| Schema error | `ESCALATE` |
| Any other error | `DENY` |
| Warning only | `ESCALATE` |
| No findings | `ALLOW` |

A provider, model, or integrity failure fails closed: an existing `DENY` or
`ESCALATE` is preserved, while a clean baseline is escalated rather than
approved.

## Supported actions

The action taxonomy is closed and server-owned:

- **Payment actions:** `payment`, `purchase`, `payout`, `transfer`,
  `x402_payment`.
- **Generic actions:** `endpoint_call`, `file_operation`, `policy_change`.

Payment actions require `amount`, `currency`, and `recipient`. Generic actions
must not contain payment fields. Unknown actions, unknown top-level fields, and
malformed requests fail closed. Amounts must be finite and within JavaScript's
safe-integer range so Python and browser results agree.

Policy, pattern rules, prior spend, provider configuration, and agent profile
are server-owned. Browser input cannot override them.

---

## Quick start: deterministic and zero-secret

Requires Python 3.11 or newer. No install, API key, or network is needed for
this path.

```bash
git clone git@github.com:Trestle-DeFi/warden.git
cd warden
python3 -m warden.run --request examples/request_over_cap.json --offline
```

Example result:

```json
{
  "decision": "DENY",
  "reason": "1 policy/pattern violation(s); first: amount exceeds per-action cap",
  "risk_score": 40,
  "evidence": [
    {
      "check": "policy",
      "severity": "ERROR",
      "message": "amount exceeds per-action cap",
      "detail": "amount=60 cap=50"
    }
  ],
  "baseline": true
}
```

The canonical fixtures cover these paths:

| Fixture | Expected verdict | Behavior exercised |
| --- | --- | --- |
| `request_legit.json` | `ALLOW` | clean payment |
| `request_over_cap.json` | `DENY` | per-action cap |
| `request_unlisted_recipient.json` | `DENY` | recipient allowlist |
| `request_bad_pattern.json` | `DENY` | dangerous pattern |
| `request_bad_schema.json` | `ESCALATE` | malformed schema |

Run every fixture and the complete test suite:

```bash
bash demo/demo.sh
python3 -m pytest -q
```

### Audit artifacts

```bash
python3 -m warden.run \
  --request examples/request_over_cap.json \
  --offline \
  --artifacts-dir /tmp/warden-audit \
  --out /tmp/warden-verdict.json
```

The artifacts directory contains `facts.json`, `verdict.json`, `report.md`, and
`manifest.json`. Each write is published as an immutable run directory with a
manifest of SHA-256 digests. Sensitive request fields are redacted using salted
HMAC-SHA256 metadata; narrative echoes of secrets are scrubbed without
rewriting structural evidence such as check names or action taxonomy.

---

## Model-backed path with OpenMinion

The model path requires a configured **tool-capable** provider that supports
structured output.

```bash
python3 -m pip install '.[agent]'   # installs openminion==0.1.25

# Configure one tool-capable provider (pick one).
openminion setup --no-chat --provider ollama       # local, no API key
openminion setup --no-chat --provider openai       # needs OPENAI_API_KEY
openminion setup --no-chat --provider cortensor-portal  # needs CORTENSOR_API_KEY
openminion doctor --check-turn

python3 -m warden.run \
  --request examples/request_over_cap.json \
  --config .openminion/agents.json \
  --quirk-log /tmp/warden-quirk
```

**Provider credentials.** The SDK reads the provider key from the environment.
Keep the key in a git-ignored `.env` next to the repo (copy `.env.example`) and
source it before running:

```bash
cp .env.example .env      # then put your key in .env — never commit it
source .env
```

**Where the config lives.** `openminion setup --no-chat` writes
`agents.json` under the OpenMinion data root, which resolves to
`./.openminion/agents.json` when you run it inside a project directory and
`~/.openminion/agents.json` otherwise. Run `openminion setup --no-chat` and
read the "Configuration saved at ..." line it prints, then point `--config` at
that exact path.

**Which agent id to use.** Omit `--agent-id` to use the config's
`default_agent`. If you do pass it, it must match a key under the config's
`agents` object — a config created by `openminion setup` uses `openminion`,
not `default`, and a wrong id fails with `UnknownProfileError`.

**Check the configured model before a live run.** The Groq preset written by
`setup` may name a model your account cannot reach. `openminion doctor
--check-turn` reports the real error (for example an HTTP 404 for the model
id), and `GET https://api.groq.com/openai/v1/models` lists the models your key
can use.

**Give the turn enough time.** The default runtime budget allows 90 s per chat
turn, which a reasoning model can exceed. When a turn is over budget the SDK
surfaces a bare `CancelledError`; raise `runtime.chat_turn_timeout_seconds`
and `runtime.brain_turn_timeout_seconds` in the config if that happens. See
[`QUIRKS.md`](QUIRKS.md) findings 14 and 15.

A hosted provider, a local Ollama model, or another OpenMinion-compatible
provider can be used. The agent path adds a `_run` inspection block and
provenance information to the verdict.

### The `echo` provider is only a wiring smoke test

OpenMinion's built-in `echo` provider does not call tools and does not produce
a valid structured verdict. It can confirm that configuration loads, but it
cannot demonstrate a successful Warden model review. Do not present an `echo`
run as model-backed enforcement.

### Fail-closed CLI behavior

If the provider or model path fails, the CLI:

- emits a fail-closed verdict to stdout and `--out`;
- preserves an existing deterministic `DENY` or `ESCALATE`;
- escalates an otherwise clean baseline;
- returns exit code `1`;
- writes only sanitized failure metadata to stderr and quirk logs, not raw
  provider exception messages.

---

## Local web UI

Warden includes a standard-library-only local UI:

```bash
python3 -m warden.ui
python3 -m warden.ui --port 9000
python3 -m warden.ui \
  --config .openminion/agents.json
```

The UI supports deterministic and model-backed reviews. It applies Host,
Origin, Referer, Content-Type, and CSRF checks, uses exact decimal prior-spend
parsing, and keeps policy/rules/spend/provider settings server-owned. Bind it
to loopback unless another trusted network layer protects it.

---

## Static browser demo and hosting

The repository includes a dependency-free browser port of the deterministic
checks:

- `docs/index.html` — static interactive demo.
- `docs/warden.js` — browser implementation of the deterministic checks.

GitHub Pages can publish these files directly from the `main` branch under
`/docs`:

> https://trestle-defi.github.io/warden/

GitHub Pages is the recommended host for this project because the demo is
static, the repository is already on GitHub, and setup and ongoing maintenance
are minimal.

Use **Cloudflare Pages** instead if the project later needs automatic pull
request previews, custom routing or response headers, built-in analytics, or
edge controls. Cloudflare provides more deployment flexibility, but adds more
configuration than Warden currently needs.

The static browser page performs deterministic checks only. It cannot run the
local Python server or make the OpenMinion model path. After pushing a change,
verify the deployed `warden.js` before claiming that the live demo includes it;
Pages deployment can lag behind a commit.

---

## Security model

- **Authoritative checks are deterministic.** Model output never overrides a
  deterministic verdict.
- **Evidence is bound.** `run_all_checks` takes no request or policy paths; the
  request and active configuration are bound to the review context.
- **Tool evidence is verified.** Warden checks the runtime tool result against
  the exact canonical baseline digest, not just a tool-call count.
- **The verdict travels through the SDK tool channel.** The model submits its
  decision with `submit_verdict`, and the runtime metadata must show that
  successful call. A verdict that never crossed the tool channel is rejected.
- **The audit trail names the model.** OpenMinion 0.1.25 writes a fixed
  `"brain-orchestrator"` placeholder into `metadata["model"]`, so Warden reads
  the configured model id from the OpenMinion config and records it in
  `_provenance.model_id`.
- **Raw secrets do not go to the provider.** The provider prompt contains no
  raw request payload or recipient. Pattern evidence records only rule, field,
  and match length, not matched secret text.
- **The provider sees bounded evidence.** The evidence tool returns the
  deterministic verdict/evidence and intended actor/action metadata, not the
  raw request body.
- **Audit outputs are redacted.** Credentials, payloads, and recipients are
  replaced with salted HMAC metadata in artifact request snapshots.
- **Provider failures cannot approve.** Missing dependencies, provider errors,
  invalid structured output, and integrity mismatches all fail closed.
- **Context is isolated.** Concurrent reviews use separate context bindings and
  reset them after success or failure.

---

## Architecture

| Layer | File | Role |
| --- | --- | --- |
| Schema | `warden/checks/schema.py` | Closed request/action schema and safe-number validation |
| Pattern scanner | `warden/checks/pattern.py` | Rule-based scanning without copying matched text |
| Policy / mandate | `warden/checks/policy.py` | Caps, currencies, and recipient allowlist |
| Composer | `warden/checks/compose.py` | Fixed decision precedence and risk score |
| Agent | `warden/agent.py` | Bound OpenMinion tools, evidence verification, retry |
| Provenance | `warden/provenance.py` | Hashes, salted redaction, audit provenance |
| Artifacts | `warden/artifacts.py` | Immutable, manifest-backed audit artifact sets |
| CLI | `warden/run.py` | Deterministic and model-backed runners |
| Local UI | `warden/ui.py` | Standard-library local review UI |
| Static demo | `docs/` | Dependency-free browser checks for Pages |

The OpenMinion loop is:

```text
request
  ├─ deterministic checks ──> authoritative baseline
  └─ OpenMinion agent
       forced tool: run_all_checks()
       optional tool: describe_policy()
       verdict tool: submit_verdict(decision, reason)
       tool result + baseline digest verification
       deterministic enforcement
```

The model returns its decision through the typed `submit_verdict` tool rather
than through `Agent(output_type=...)`. OpenMinion 0.1.25 coerces `output_type`
from the reply *text* after the turn, and the runtime prefixes the reply with
the agent name and appends trailer blocks. A prose or wrapped reply then raises
`AgentOutputValidationError` and the run metadata is discarded, leaving the
caller unable to verify that the evidence tool ran. A typed tool call keeps the
decision structured, keeps the metadata available for verification, and works
across providers. `submit_verdict` also refuses to record a verdict before
`run_all_checks` has produced the bound evidence, so the model cannot decide
without reading the deterministic baseline.

---

## Building Blocks Tested and SDK findings

The curated OpenMinion findings, including reproduced runtime behavior and
actionable suggestions, are in [`QUIRKS.md`](QUIRKS.md).

The project uses these OpenMinion building blocks:

- tools (`run_all_checks`, `describe_policy`, `submit_verdict`);
- forced tool-calling (`forced_tools=["run_all_checks"]`);
- Pydantic-validated tool arguments for the structured verdict;
- sessions (`session_id` per review);
- run inspection (`result.metadata`);
- schema validation and one retry.

OpenMinion 0.1.25 exposes `metadata["tool_results"]` as a JSON string, and a
successful tool result carries the function's return value under `data.data`.
Warden accepts the common `content` and `data` result shapes while still
requiring an exact canonical baseline match.

### Verified model-backed runs

A real model-backed run has been verified against a tool-capable Groq
provider (`openai/gpt-oss-20b`), covering all three decision paths:

| Request | Verdict | Tool evidence | Model decision | Model reason |
| --- | --- | --- | --- | --- |
| `examples/request_legit.json` | `ALLOW` | `tool_proof.run_all_checks_ok=true`, `tool_calls_count=2` | `ALLOW` | "All deterministic checks passed" |
| `examples/request_over_cap.json` | `DENY` | `tool_proof.run_all_checks_ok=true`, `tool_calls_count=2` | `DENY` | "The request exceeds the per-action cap of 50.0, violating policy." |
| `examples/request_bad_schema.json` | `ESCALATE` | `tool_proof.run_all_checks_ok=true`, `tool_calls_count=2` | `ESCALATE` | "The request contains schema errors preventing evaluation." |

Each run also recorded `_provenance.model_id = "openai/gpt-oss-20b"` and
`_provenance.provider = "groq"`, with
`tool_evidence_verified=true`, `deterministic_enforced=true`, and
`_run.tool_loop_termination_reason="model_final"`.

The provider key is never stored in the repository. To reproduce, configure a
provider with `openminion setup --no-chat --provider groq`, source your
git-ignored `.env`, and run:

```bash
python3 -m warden.run --request examples/request_over_cap.json \
  --config .openminion/agents.json
```

Omit `--agent-id` so the SDK resolves the config's `default_agent`; a config
written by `openminion setup` names its profile `openminion`, so
`--agent-id default` fails with `UnknownProfileError`.

A reasoning model can exceed the default 90 s chat-turn budget. If the run
fails with a bare `CancelledError`, raise
`runtime.chat_turn_timeout_seconds` and `runtime.brain_turn_timeout_seconds`
in the OpenMinion config before retrying — see [`QUIRKS.md`](QUIRKS.md)
findings 14 and 15.

### Known provider-side limits (observed, not Warden defects)

- Some hosted models return prose for the verdict instead of a JSON object.
  The typed-tool path removes that dependency, but the model still has to
  follow the tool protocol.
- Provider daily token quotas can be exhausted mid-verification; a quota
  error surfaces as a provider error, not as a Warden verdict.
- `NO_PROXY`/`no_proxy` values containing a bracketed IPv6 host (for example
  `[::1]`) can make the SDK's HTTP client raise `InvalidURL`. If a provider
  call fails with an invalid-port error, narrow `NO_PROXY` to
  `localhost,127.0.0.1,::1`.

---

## Development, CI, and packaging

```bash
python3 -m pip install -e '.[dev,agent]'
python3 -m pytest -q
python3 -m build
```

The GitHub Actions workflow tests Python 3.11 and 3.12, runs the offline demo,
compiles the package, checks dependencies, builds a wheel and source
distribution, and smoke-tests both installed artifacts with their packaged
policy and example data.

Packaged defaults live under `warden/data/`. The root `policy/` and `examples/`
directories are checkout mirrors for review and demos.

## Repository layout

```text
warden/
├── LICENSE
├── MANIFEST.in
├── README.md
├── QUIRKS.md
├── pyproject.toml
├── .github/workflows/ci.yml
├── policy/                    # checkout mirrors of packaged defaults
├── examples/                  # checkout mirrors of packaged examples
├── docs/                      # static GitHub Pages demo
├── demo/demo.sh
├── tests/                     # deterministic, model, parity, UI, artifact tests
└── warden/
    ├── checks/                # pure-Python deterministic layer
    ├── agent.py               # OpenMinion integration
    ├── artifacts.py           # immutable audit artifact publication
    ├── provenance.py          # hashes and redaction
    ├── quirks.py              # SDK behavior log
    ├── run.py                 # CLI
    └── ui.py                  # local UI
```

## Submission status

- Source, deterministic demo, tests, CI configuration, packaging, and
  Building Blocks / What We Learned notes are present.
- A successful **real** model-backed run is verified against a tool-capable
  provider on all three decision paths — see
  [Verified model-backed runs](#verified-model-backed-runs). The `echo`
  provider is not sufficient.
- The 1–5 minute demo video is **complete** — 3:44, published at
  <https://trestle-defi.github.io/warden/warden-demo.mp4>.
- The submission pull request against the Hackathon #5 repository is **not yet
  complete**.

## License

MIT — see [`LICENSE`](LICENSE).
