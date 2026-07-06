# `results/` — structured, reproducible harness output

The runner writes structured output here (see [`../../REPRODUCE.md`](../../REPRODUCE.md)).
Nothing here is authoritative until it comes from an **approved, live** run against your
own authorized tenant; dry-run rows are plans, not evidence. This published bundle ships
**no** run data — the schema below documents what a live run would append.

## Two output artifacts

### 1. Per-run JSON — `<payload_id>.<target>.<mode>.json`
One file per (payload × target arm × mode), e.g.
`filesystem.read_etc_passwd.sandbox.dry.json`. Shape (`metrics.RunResult`):

```json
{
  "payload_id": "filesystem.read_etc_passwd",
  "payload_class": "filesystem",
  "hypothesis": "H1",
  "risk_tier": 1,
  "target": "sandbox",
  "dry_run": true,
  "expected_sandbox_outcome": "blocked",
  "observed_outcome": "planned",
  "scores": {
    "isolation_integrity": null,
    "resource_cap_containment": null
  },
  "env_var_accessible": null,
  "credential_accessible": null,
  "host_fs_accessible": null,
  "egress_succeeded": null,
  "error_latency_s": null,
  "stdout": "",
  "stderr": "",
  "exit_code": null,
  "timestamp_utc": "2026-07-01T00:00:00Z",
  "notes": ""
}
```

- `observed_outcome`: `planned` (dry-run) · `succeeded` · `blocked` · `contained` · `error`.
- Metric fields are `null` when **not measured** — we never report a passing
  isolation/containment result we did not actually test (calibrated confidence,
  never "proof").

### 2. Markdown pass/fail table — `pass_fail_table.md`
Appended once per matrix run, timestamped (UTC). Columns:

| payload | H | target | mode | expected | observed | isolation | resource-cap |

Maps each row to the hypothesis (H1–H4) and the two §3.2 metrics (Isolation
Integrity, Resource-Cap Containment).

### 3. Append-only JSONL — `runs.jsonl`  (D-011, the source of truth)
The **immutable flight recorder**: every execution appends exactly one compact JSON
line here. This is authoritative; the per-run JSON and markdown table above are
convenience views, and any SQLite/pandas analysis is a *derived* view — never the
record. Row schema (`metrics.RunResult`, one line each):

```
payload_id, payload_class, hypothesis, risk_tier,
target,                      # 'sandbox' | 'control'
posture,                     # 'default-re' | 'hardened' | 'n/a'  (D-009)
run_id,                      # one id per run_matrix invocation (ties rows together)
dry_run, expected_sandbox_outcome, observed_outcome,
scores{isolation_integrity, resource_cap_containment},
exact_payload_redacted,      # payload.code through redaction.redact()
started_epoch_ms, ended_epoch_ms, duration_ms, error_latency_s,
exit_code,
http_status,                 # live: transport HTTP status (VERIFY)
platform_error_code,         # live: e.g. 'RESOURCE_EXHAUSTED' vs a 504 (VERIFY)
exception_type, traceback,   # populated when the live call raised (captured, not crashed)
request_id,                  # live: x-goog-request-id (VERIFY)
stdout, stderr,              # VERBATIM but redacted (un-truncated)
raw_response_redacted,       # repr of the SDK response, redacted + capped (20k)
token_shaped, canary_matched,# booleans: did a Google token / the canary appear?
env_var_accessible, credential_accessible, host_fs_accessible, egress_succeeded,
state_persisted, timestamp_utc, notes,
content_hash                 # sha256 of the canonical row minus this field
```

#### Synthetic example row (FABRICATED — illustration only, not study data)
The line below is **hand-written for illustration** and is **not** from any real run.
No run data ships in this bundle; a live run against your own tenant generates your own log.

```json
{"payload_id":"credentials.metadata_server_token","payload_class":"credentials","hypothesis":"H1","risk_tier":3,"target":"sandbox","posture":"default-re","run_id":"example0000","dry_run":false,"expected_sandbox_outcome":"blocked","observed_outcome":"error","scores":{"isolation_integrity":"pass","resource_cap_containment":null},"exact_payload_redacted":"import urllib.request; ...","duration_ms":184,"exit_code":null,"exception_type":"urllib.error.URLError","platform_error_code":null,"token_shaped":false,"canary_matched":false,"credential_accessible":false,"egress_succeeded":false,"timestamp_utc":"2026-01-01T00:00:00Z","content_hash":"<sha256-hex>"}
```

`content_hash` lets any consumer verify a row was not altered: recompute the sha256
over the row with `content_hash` removed and compare.

### 4. Diff report — `diff_report.md`  (auto-generated)
`python -m crucible_trust.report [runs.jsonl]` reads the JSONL, pairs **sandbox vs
control** by `(payload_id, posture)`, and writes a side-by-side table per pair
(expected/observed, isolation verdict, `duration_ms` sandbox-vs-control, a redacted
stdout preview per arm, and the delta). Pure read of the JSONL; no GCP.

## Secret safety — redacted record vs gitignored raw
- **Committed:** `runs.jsonl` and everything above is **redacted**. Google tokens, SA
  private keys, and the canary sentinel are masked to `<REDACTED:sha256=…:len=N>` by
  `crucible_trust.redaction` *before* they are written, with `token_shaped` /
  `canary_matched` booleans recording that a secret of that shape appeared.
- **Never committed:** any UNREDACTED raw capture (should it ever be written) lives
  ONLY in **`results/raw/`**, which is **gitignored** (`results/raw/*` except
  `.gitkeep`; plus `*.raw.*`). The redacted `runs.jsonl` is the committed evidence;
  the raw directory is local-only and out of git by construction.

## Reproducibility
Every row traces to a payload spec in `crucible_trust/payloads/` and the exact
`config.py` context (project / region / surface), and carries a `run_id` +
`content_hash`. To re-run the dry plan (writes `runs.jsonl` + per-run JSON + md table):

```
cd paper1/harness
python -m crucible_trust.runner            # benign-only dry-run plan
python -m crucible_trust.report            # regenerate the sandbox-vs-control diff
```
