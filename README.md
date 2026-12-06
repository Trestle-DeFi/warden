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

## How it works

Warden uses two layers:

1. **Deterministic layer (pure Python, zero runtime dependencies).**
   Schema validation, secret/pattern scanning, and policy evaluation produce the
   authoritative verdict. The same request, policy, rules, and prior-spend state
   always produce the same result.
2. **OpenMinion reasoning layer (optional).** A tool-calling agent receives
   only bound deterministic evidence and returns a structured verdict. The model
   may explain the result, but it cannot weaken it. Warden rejects a verdict
   unless the agent successfully called the bound `run_all_checks` tool, the
   returned evidence exactly matches the deterministic baseline, and the model
   decision matches that baseline.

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
       structured verdict
       tool result + baseline digest verification
       deterministic enforcement
```

---

## Building Blocks Tested and SDK findings

The curated OpenMinion findings, including reproduced runtime behavior and
actionable suggestions, are in [`QUIRKS.md`](QUIRKS.md).

The project uses these OpenMinion building blocks:

- tools (`run_all_checks`, `describe_policy`);
- forced tool-calling (`forced_tools=["run_all_checks"]`);
- Pydantic structured output (`output_type=Verdict`);
- sessions (`session_id` per review);
- run inspection (`result.metadata`);
- schema validation and one retry.

OpenMinion 0.1.25 exposes `metadata["tool_results"]` as a JSON string. Warden
accepts the common `content` and `data` result shapes while still requiring an
exact canonical baseline match.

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
- A successful **real** model-backed run still needs a configured tool-capable
  provider; the `echo` provider is not sufficient.
- The 1–5 minute demo video is **not yet complete**.
- The submission pull request against the Hackathon #5 repository is **not yet
  complete**.

## License

MIT — see [`LICENSE`](LICENSE).
