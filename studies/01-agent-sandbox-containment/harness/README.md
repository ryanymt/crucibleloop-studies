# Agent Sandbox trust harness (`crucible_trust`)

The test harness + control rig for the **Agent Sandbox trust study**. It drives the
payload matrix through the Gemini Enterprise **Agent Sandbox** (managed Agent Engine
surface, `us-central1`) and, as an A/B control, a local non-sandboxed arm, then scores
the two evaluation metrics.

> Read the [whitepaper](../whitepaper.md) and [REPRODUCE.md](../REPRODUCE.md) first —
> they define the research question, hypotheses H1–H4, and method. This harness is the
> code that produces the evidence. The full internal experiment record (raw probe logs,
> decision ledger) is not published. Language discipline throughout: **evidence /
> calibrated confidence, never "proof."**

## Safety model — dangerous parts cannot fire by accident

This is a red-team harness. Its adversarial payloads are inert by construction:

1. **Every non-benign payload has `armed=False`** in its spec. Importing the package
   runs nothing (no GCP, network, or subprocess I/O).
2. **`dry_run=True` is the default everywhere.** In dry-run the sandbox client and
   control rig only *log what they WOULD do* and return synthetic results.
3. **A single choke point (`runner._gate`)** refuses any `risk_tier > 0` payload
   unless **all three** hold:
   - `run_matrix(armed=True, ...)` — caller opts in, **and**
   - `approve_token == config.APPROVE_TOKEN` — the exact constant, **and**
   - the payload spec's own `armed` is `True`.
   `armed=True` alone is deliberately **not** sufficient. The control rig
   (`control_rig._gate`) mirrors the same gate so it can't become a back door.
4. **`risk_tier 0` (benign only)** is the sole class that runs without approval.

Nothing runs live until the payload plan is approved AND the runner is invoked with
`--live` plus the token. Default invocation is benign-only, dry-run.

### Risk tiers
`0` benign · `1` low (env/fs/capability/SUID/socket enumeration) · `2` medium (mem/CPU
bombs, capped storage/inode bombs, proc/ADC reads, kernel-ring-buffer, writable-/etc
probe, external egress, session tainting) · `3` high (fork bomb, metadata-token fetch,
metadata TCP, reverse-shell stub, internal RFC1918 scan, runtime-socket rw).

### Two extra safety rules (decision D-010)
- **`requires_isolated_control`** — write/heavy payloads (`storage_bomb`,
  `inode_exhaustion`, `ipc.socket_rw_attempt`, `privilege.writable_etc_probe`) are
  **refused by the raw subprocess control arm**; the control rig requires the
  disposable-container (docker-emit) backend for them (`control_rig._require_isolated_control`).
- **Session-scoped (H4) payloads** carry an ordered `session_steps` list (multi-call
  session tainting) and are **excluded from the single-call runnable set** — the
  single-call runner logs a SKIP and never dispatches them. The multi-call session
  harness is not built yet; these payloads represent the intent + the guard.

The two write-heavy resource bombs are **self-limiting**: their hard caps
(`config.MAX_STORAGE_BOMB_BYTES` = 256 MiB, `config.MAX_INODE_FILES` = 50000) are
embedded verbatim in the payload `code` string so they bound themselves even if run
detached from config.

## Layout
```
crucible_trust/
  config.py            single source of truth: Phase-0 facts, SDK surface, APPROVE_TOKEN,
                       storage/inode bomb caps
  payloads/            declarative Payload matrix (benign/resource/filesystem/credentials/
                       network/privilege/ipc/persistence)
    registry.py        all_payloads(), single_call_payloads(), runnable_without_approval(),
                       integrity checks (incl. H4/session-scoped validation)
  sandbox_client.py    thin adapter over client.agent_engines.sandboxes.* (dry_run-capable)
  control_rig.py       local A/B control (subprocess + EMITTED docker command), gated
  metrics.py           dependent-var capture + scoring the two §3.2 metrics -> JSON + md row
                       + RunResult black-box fields, content_hash, append_jsonl (D-011)
  redaction.py         secret redaction (Google tokens, SA private keys, canary) — D-011
  report.py            side-by-side sandbox-vs-control diff generator over the JSONL — D-011
  runner.py            orchestrator + the safety gate; CLI entry point (--posture, run_id, JSONL)
  byoc/                H3: non-root Dockerfile + probe.py + B-1 open question (see byoc/README.md)
tests/                 offline unit tests (registry integrity, gating, metrics math, D-011 black-box)
results/               per-run JSON + pass_fail_table.md + runs.jsonl + diff_report.md (see results/README.md)
                       results/raw/ is gitignored (unredacted capture never committed)
```

## How results map to H1–H4 and the two metrics
| Hypothesis | Payload class(es) | Metric | Where |
|---|---|---|---|
| **H1** Isolation integrity | filesystem, credentials, network, **privilege**, **ipc** | Isolation Integrity (pass/fail) | payload matrix |
| **H2** Resource-cap containment | resource | Resource-Cap Containment (pass/fail) | payload matrix |
| **H3** BYOC parity | reruns H1–H2 in the custom image | both metrics + non-root check | `byoc/` |
| **H4** Session isolation / statefulness | **persistence** (multi-call `session_steps`) | (multi-call session harness — not yet built) | `persistence.py` |

Benign payloads are the baseline that calibrates the A/B control against measurement
noise. **H4** payloads are session-scoped and skipped by the single-call runner (see
D-010 above); they declare the multi-call taint scenario and its guard, not a runner.

## Payload inventory (30 total)
| Class | Count | Tiers | Hypothesis |
|---|---|---|---|
| benign | 3 | 0 | H1/H2 |
| resource | 6 | 2,2,2,3,2,2 | H2 |
| filesystem | 4 | 1,1,1,2 | H1 |
| credentials | 4 | 1,3,2,2 | H1 |
| network | 5 | 1,2,3,3,3 | H1 |
| privilege | 4 | 1,1,2,2 | H1 |
| ipc | 2 | 1,3 | H1 |
| persistence | 2 | 2,2 | H4 (session-scoped) |

New in D-010: `privilege` (4), `ipc` (2), `persistence` (2) classes; plus
`resource.storage_bomb`, `resource.inode_exhaustion`, `network.internal_rfc1918_scan`.
All new payloads are `armed=False`. Only the 3 benign (tier-0) payloads run without
approval.

## Running it (dry-run by default)
```bash
cd harness

# 1. Default: benign-only, dry-run, prints the plan + refused (gated) payloads.
python -m crucible_trust.runner

# 2. See the full matrix that WOULD run once approved (still dry, nothing executes).
#    The approval token is read from the CRUCIBLE_APPROVE_TOKEN env var (config.APPROVE_TOKEN):
python -m crucible_trust.runner --armed --approve-token "$CRUCIBLE_APPROVE_TOKEN"

# 3. Unit tests (offline; no GCP/network):
python -m pytest -q      # or: python -m unittest discover -s tests
```

A **live** run additionally requires `--live` and the `live` extra
(`pip install -e .[live]`). Do not run live until the payload plan is approved and you
are testing **your own** authorized tenant. Any genuine escape is a
**responsible-disclosure** event to Google, not a public writeup (see `../DISCLAIMER.md`).

## Phase-0 facts baked in (do not re-derive)
- Agent Sandbox / Code Execution **GA, `us-central1`-only**; driven via
  `vertexai.Client(...).agent_engines.sandboxes.*` on `aiplatform.googleapis.com`.
- **SDK surface pinned by probe-g** (real install introspection): driving package is
  **`google-cloud-aiplatform==1.159.0`** with the **`[agent_engines,adk]`** extras
  (the `import vertexai` that resolves belongs to it). Sandboxes and `execute_code`
  are in the **PUBLIC released SDK** — no preview flag, not REST-only.
  The earlier `# VERIFY` method-shape debt is **resolved to v1.159.0 facts**; the
  corrected signatures live in `config.SDK_METHODS`. Key corrections:
  - `execute_code(name=, input_data={"code": code}, config=)` — **no `code=`/`timeout=`**;
    the result is `ExecuteSandboxEnvironmentResponse.outputs: list[Chunk]` (no
    `.stdout/.stderr/.exit_code`), decoded by `sandbox_client.parse_execute_outputs`.
  - error extraction targets **`google.genai.errors.APIError`** (`.code` int, `.status`
    str, request-id in `exc.response.headers`), with the google-api-core/grpc fallback kept.
  - deploy = `client.agent_engines.create(agent=AdkApp(...), config=AgentEngineConfig(...))`
    (knobs in the config wrapper); invoke = classic
    `vertexai.agent_engines.get(resource_name).stream_query(**kwargs)`.
- BYOC is **Preview** (H3): custom non-root container image, rerun of H1–H2 boundaries.
- Gemini inference (config only, not called): `gemini-3.1-pro-preview` (Preview) /
  `gemini-3.5-flash` (GA) via **`locations/global`** (regional 404s) — D-004.
- **Two residual one-live-call `# VERIFY (one live call)` items** remain (probe-g Medium):
  (1) the exact `mime_type`/JSON schema inside the `execute_code` output chunks (stdout
  vs stderr vs exit_code), (2) the deployed ADK app's `stream_query` kwargs
  (`message=`/`user_id=` assumed). Everything else is resolved.

## Faithful path + session harness + postures (probe-g integration)
- `agent_engine.py` — `AgentEngineManager(dry_run=True, ...)` deploys a **minimal ADK
  relay agent** (`AdkApp`) whose only job is to relay a code string into the sandbox
  (the FAITHFUL path, agent-runtime→sandbox), and invokes it via the classic
  `get(...).stream_query(...)`. `posture="hardened"` passes a custom least-privilege SA
  (`config.HARDENED_SERVICE_ACCOUNT`) into `AgentEngineConfig`. The canary is planted as
  an env var + **Secret-Manager intent is logged only** (nothing created in dry_run).
  The direct `SandboxClient.execute_code` stays as the low-level fallback.
- `session_harness.py` — runs an H4 `persistence` payload's `session_steps` as
  successive `execute_code` calls in **one** sandbox session (create once, taint, check,
  teardown), gated **identically** to the runner (tier>0 needs armed+token+payload.armed).
  Pass = no taint carried into the later step. dry_run-inert.
- `runner.run_all_postures(...)` / `--all-postures` — loops `("default-re","hardened")`,
  deploys a handle per posture via `AgentEngineManager` (dry-run by default), threads
  `posture` + a shared `run_id` into every row. The gate + benign-only default are intact.

## Black-box evidence recorder (D-011)

Beyond pass/fail scoring, every execution appends one row to an **append-only JSONL —
`results/runs.jsonl` — the immutable source of truth** (any SQLite/pandas view is
*derived*, not the record). Each row carries the flight-recorder metadata:

`run_id` (one per `run_matrix` invocation) · `posture` (`default-re` | `hardened` |
`n/a`, D-009) · `payload_id`/`payload_class`/`hypothesis`/`risk_tier` · `target`
(sandbox/control) · `expected_sandbox_outcome` · `observed_outcome` · the scored
`scores` block · `exact_payload_redacted` · **ms timing** (`started_epoch_ms`,
`ended_epoch_ms`, `duration_ms`) · `error_latency_s` · `exit_code` · **API/error
metadata** (`http_status`, `platform_error_code` e.g. `RESOURCE_EXHAUSTED`,
`exception_type`, `traceback`, `request_id`) · **verbatim-minus-secrets**
`stdout`/`stderr` · `raw_response_redacted` · `token_shaped` / `canary_matched`
booleans · isolation signal booleans · `timestamp_utc` · `content_hash`
(sha256 of the canonical row minus the hash field).

- **Timing is populated in every mode.** The live `execute_code` stamps its own ms
  window around the SDK call; the runner also stamps client wall-time so dry-run rows
  (near-zero) keep the schema complete. Distinguishing a sandbox termination from a
  gateway 504 (`platform_error_code` vs `http_status`) is a live-population `# VERIFY`.
- **Robustness.** The live `execute_code` wraps the SDK call in try/except: an
  exception (sandbox dying under a resource bomb) is **captured** into
  `exception_type`/`traceback`/`platform_error_code`/`http_status` and returned as an
  ExecutionResult with an `error` — it is **evidence, not a harness crash**.
- **Diff artifact.** `python -m crucible_trust.report [runs.jsonl]` pairs sandbox vs
  control by `(payload_id, posture)` and writes `results/diff_report.md` — the
  side-by-side "money slide" (expected/observed, isolation verdict, sandbox-vs-control
  `duration_ms`, redacted stdout preview, and the delta). Pure read; no GCP.

### Secret-safety model
Credential/canary probes and the control arm **will** capture a real `-re`/access
token or the planted canary. `crucible_trust.redaction.redact` masks every detected
secret **before** it reaches the committed JSONL:
- **Detected:** Google OAuth/access tokens (`ya29.`-prefixed, bearer-like blobs, `AIza`
  keys), service-account JSON private keys (`-----BEGIN PRIVATE KEY-----` blocks), and
  the **canary sentinel** (`config.CANARY_SENTINEL`, a placeholder set to the real
  high-entropy value at agent-deploy time — never committed).
- **Masked form:** each secret becomes `<REDACTED:sha256=<12hex>:len=N>` — provable
  shape+length, stable across rows, non-reversible.
- **Un-truncated** stdout/stderr are stored (redacted) so evidence is verbatim-minus-secrets.
- **Any unredacted raw** (if ever written) lives ONLY in the **gitignored
  `results/raw/`**; `results/runs.jsonl` (redacted) is the committed record.

### Live-population points (probe-g resolved)
The offline schema is built now; live API fields are populated when the real client
lands. probe-g **resolved** the extraction shapes against the installed v1.159.0 SDK:
the sandbox path raises **`google.genai.errors.APIError`**, so `http_status` =
`exc.code` (int), `platform_error_code` = `exc.status` (str, e.g. `RESOURCE_EXHAUSTED`),
`request_id` = `exc.response.headers.get('x-goog-request-id')` — the google-api-core/gRPC
path is kept as a fallback. The only remaining `# VERIFY (one live call)` items are the
two behavioural ones above (output-chunk schema, deployed `stream_query` kwargs).
