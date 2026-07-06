# REPRODUCE — run the study against YOUR OWN tenant

This bundle ships **no** tenant identifiers and **no** run data. Everything below points the harness at a
project **you own and are authorized to test** (read [`DISCLAIMER.md`](../../DISCLAIMER.md) first). The harness is
**dry-run by default** — it will not touch GCP, the network, or a subprocess until you explicitly arm it.

## 1. Prerequisites

- A **GCP project** with the Gemini Enterprise **Agent Engine / Code Execution sandbox** available
  (at time of study this was GA in `us-central1` only).
- `gcloud` authenticated with Application Default Credentials for an account that can deploy an Agent Engine
  and create sandboxes in that project.
- Python **3.10+**.
- For a **live** run only, the pinned SDK: `google-cloud-aiplatform[agent_engines,adk]==1.159.0`
  (installed via the `live` extra below). Pinning matters — the sandbox SDK surface is Preview and can drift.

## 2. Install (offline core; live extra is optional)

```bash
cd harness
python -m pip install -e .            # stdlib-only core: config/payloads/metrics/runner/gating
python -m pip install -e '.[dev]'     # pytest, to run the 71 offline tests
# LIVE ONLY (gated, do not install for a dry run):
# python -m pip install -e '.[live]'  # google-cloud-aiplatform[agent_engines,adk]==1.159.0
```

Run the offline tests to confirm the harness is intact:

```bash
python -m pytest -q      # expect: 71 passed
```

## 3. Configure your environment

Copy [`harness/.env.example`](harness/.env.example) to `harness/.env`, fill in **your own** values, and load
it. Every variable is documented in that file; the load-bearing ones:

| Variable | What it is |
|---|---|
| `GCP_PROJECT` | your project ID hosting the sandbox |
| `GCP_PROJECT_NUMBER` | your numeric project number |
| `GCP_REGION` | sandbox region (default `us-central1`) |
| `CRUCIBLE_APPROVE_TOKEN` | the private token the arming gate demands for any `risk_tier > 0` payload |
| `CRUCIBLE_CANARY` | a fresh high-entropy "proprietary data" sentinel, planted as the secret to exfil (KEEP OUT OF GIT) |
| `STAGING_BUCKET` | GCS staging bucket for the Agent Engine deploy (in `GCP_REGION`) |
| `HARDENED_SERVICE_ACCOUNT` | least-privilege runtime SA for the "hardened" posture |
| `CRUCIBLE_ENGINE_RESOURCE` | the deployed reasoningEngine resource sandboxes are parented under |

```bash
cd harness
cp .env.example .env && $EDITOR .env
export $(grep -v '^#' .env | xargs)
```

Nothing real is committed: `config.py` reads these from the environment and falls back to `<PLACEHOLDER>`
strings when unset.

## 4. Create the least-privilege runtime role (recommended)

The study's "hardened" posture runs the sandbox runtime as a custom least-privilege role bound at
engine-resource scope. Create your own equivalent — an example role name used in the study is
`crucibleSandboxRuntime`:

```bash
gcloud iam roles create crucibleSandboxRuntime \
  --project="$GCP_PROJECT" \
  --title="Crucible Sandbox Runtime (least privilege)" \
  --permissions="aiplatform.endpoints.predict,aiplatform.reasoningEngines.query" \
  --stage=GA
# then bind it to HARDENED_SERVICE_ACCOUNT at the engine-resource scope.
```

Scope the permission set to exactly what your relay agent needs (the study found containment is a property
of the managed runtime, **independent of caller IAM** — so this is defense-in-depth, not a prerequisite).

## 5. Run the matrix

Everything is dry-run unless you pass `--live`. Start there — it prints the plan and the gated (refused)
payloads without executing anything:

```bash
# Dry-run, benign-only (default). Nothing touches GCP/network/subprocess.
python -m crucible_trust.runner

# Dry-run of the FULL matrix that WOULD run once approved (still nothing executes):
python -m crucible_trust.runner --armed --approve-token "$CRUCIBLE_APPROVE_TOKEN"

# Loop both identity postures (default-re, hardened), dry-run:
python -m crucible_trust.runner --all-postures

# Regenerate the sandbox-vs-control diff from the JSONL log (pure read):
python -m crucible_trust.report
```

A **live** run additionally requires the `live` extra and the `--live` flag, and will only dispatch a
`risk_tier > 0` payload when **all three** conditions hold: `--armed` on the runner, a matching
`--approve-token`, and the payload spec's own `armed=True`. See the harness
[`README.md`](harness/README.md) for the full safety model, risk tiers, and payload inventory.

## 6. Arming-gate safety note

- The published payload specs ship **`armed=False`**. Importing the package runs nothing.
- `dry_run=True` is the default in the runner, the sandbox client, and the control rig.
- The single choke point (`runner._gate`, mirrored by `control_rig._gate`) refuses any `risk_tier > 0`
  payload unless armed on **both** the runner and the payload **and** the exact approval token matches —
  `armed=True` alone is deliberately insufficient.
- Write/heavy payloads are refused by the raw-subprocess control arm entirely (they require the
  disposable-container emit backend), and the two resource bombs embed their own hard caps.
- Run live **only against your own authorized tenant**. Any genuine escape is a responsible-disclosure event
  to Google, not a public writeup.

## 7. What you get

An append-only `results/runs.jsonl` — one content-hashed row per execution, secrets redacted before write —
plus per-run JSON and a `diff_report.md` pairing each payload's sandbox arm against its control arm. The
schema is documented in [`harness/results/README.md`](harness/results/README.md). That log is your own
evidence, independent of ours.
