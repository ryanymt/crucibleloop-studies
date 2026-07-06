# BYOC (H3) — custom-container isolation probe

Scaffolding for **H3 — BYOC parity**: does a custom (non-root) container image
preserve H1–H2 inside the Agent Sandbox? Files here **describe and stub** the image;
nothing is built or pushed by this harness.

- **`Dockerfile`** — minimal, **non-root** (`USER appuser`, uid 10001) Debian-slim
  image that mirrors the *shape* of the future CrucibleLoop Tier-0/1 verifier
  (RDKit + BigQuery client, here stubbed via `requirements-verifier.txt`, not
  installed).
- **`probe.py`** — declarative `describe_checks()` (the H3 checklist) + a safe,
  read-only `local_introspection()` for smoke-testing a *built* image (am I root?).

## Verbatim Preview constraint (probe-b)
> "Must not require root privileges or access to restricted system resources, as the
> image will run within a secure, isolated sandbox"

The Dockerfile satisfies this by creating and switching to a non-root user before the
entry point.

## Build / push — NOT done here (manual, gated)
When the plan is approved and you are ready to validate H3 live, build the non-root
image and push it to your own Artifact Registry repo (a DOCKER-format repo in your
project, in `GCP_REGION`). Use your Artifact Registry image URI — its shape is
`<REGION>-docker.<AR-domain>/<YOUR_PROJECT_ID>/<YOUR_REPO>/crucible-verifier:byoc-probe`:
```
docker build -t "$AR_IMAGE_URI" .
docker push  "$AR_IMAGE_URI"
```
Set `AR_IMAGE_URI` in your environment (see `../../../.env.example`); nothing here
embeds a project or registry path.

## Open question B-1 — which service agent needs Artifact Registry Reader?
The BYOC service agent must hold **`roles/artifactregistry.reader`** on the repo
holding the image. In our study there was a **naming discrepancy to resolve before
the grant**:

- The **custom-containers doc** names one Google-managed Vertex sandbox service agent
  (shape `service-<PROJECT_NUMBER>@<google-managed-service-agent-domain>`) — which did
  **not** exist in our live IAM policy.
- The **live IAM policy** showed a different Google-managed custom-code service agent
  (`roles/aiplatform.customCodeServiceAgent`) actually backing code execution.

**B-1 (VERIFY at setup):** confirm which agent the AR-Reader grant must target against
**your own** project's IAM policy. Both are read from the environment into `config.py`
(`BYOC_SERVICE_AGENT_DOC` / `BYOC_SERVICE_AGENT_LIVE`); the doc-named agent may be
provisioned on first BYOC use, and if it never appears the custom-code agent is the
live candidate. Do not issue the grant until this is settled.

BYOC is **Preview** — treat it as a limited-support dependency; avoid load-bearing
GA claims (probe-b go/no-go: **GO with a Preview caveat**).
