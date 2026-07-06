"""Single source of truth for the Agent Sandbox trust harness.

All environment-specific facts (tenant, region, model IDs, API surface) live here so
the rest of the package never re-derives them. Tenant-specific values are read from
environment variables (see ../.env.example and ../../REPRODUCE.md) so the published
harness carries NO account/project identifiers — point it at YOUR OWN tenant.

Design rule: NOTHING in this module performs I/O. It only declares constants and
lightweight dataclasses. No GCP calls, no network, no model inference.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

# --------------------------------------------------------------------------- #
# Tenant / region  — read from the environment; placeholders when unset.
# Set these to YOUR OWN values (see ../.env.example). NEVER commit real ones.
# --------------------------------------------------------------------------- #

ACCOUNT = os.environ.get("GCP_ACCOUNT", "<YOUR_GCLOUD_ACCOUNT>")
PROJECT_ID = os.environ.get("GCP_PROJECT", "<YOUR_PROJECT_ID>")
PROJECT_NUMBER = os.environ.get("GCP_PROJECT_NUMBER", "<YOUR_PROJECT_NUMBER>")

# Agent Sandbox / Code Execution is GA and (at time of study) us-central1-ONLY.
# Routed through GCP_REGION so it is configurable, defaulting to us-central1.
SANDBOX_REGION = os.environ.get("GCP_REGION", "us-central1")

# The sandbox family is served by the Agent Platform API (formerly Vertex AI).
# There is NO separate sandbox.googleapis.com. (probe-a)
AIPLATFORM_API = "aiplatform.googleapis.com"


# --------------------------------------------------------------------------- #
# Gemini inference  (probe-d, D-004)  — CONFIG ONLY. The harness must not call
# these; they are here so a future payload-generation step (e.g. deriving a
# payload from a "poisoned CSV" scenario, §2.1) has a single place to read from.
# --------------------------------------------------------------------------- #

# D-004: regional us-central1 generateContent 404s for both models; global returns 200.
# The "region-calibrated to us-central1" framing therefore applies to sandbox/Batch
# COMPUTE, not to model inference.
GEMINI_LOCATION = "global"  # locations/global, NOT us-central1

GEMINI_PRO_MODEL = "gemini-3.1-pro-preview"  # Preview
GEMINI_FLASH_MODEL = "gemini-3.5-flash"      # GA (stable fallback)

# thinkingLevel is set via generationConfig.thinkingConfig (D-004).
GEMINI_THINKING_LEVEL = "HIGH"


# --------------------------------------------------------------------------- #
# Agent Sandbox SDK surface  (probe-g: real install introspection @ v1.159.0)
#
# Driving package = google-cloud-aiplatform==1.159.0 (the `import vertexai` that
# resolves belongs to it; the standalone `vertexai` PyPI dist is shadowed/redundant).
# Extras: [agent_engines,adk]. Surface lives under vertexai._genai.* reached via the
# stable public entrypoint:
#   client = vertexai.Client(project=PROJECT_ID, location=SANDBOX_REGION)
#   client.agent_engines.sandboxes.{create, get, execute_code, list, delete}
#
# These are recorded as strings (not called) so the adapter files that touch the SDK
# can reference them, and a reviewer can correct them in a single place. Probe G
# resolved the earlier `# VERIFY` debt against the installed 1.159.0 SDK: sandboxes
# and execute_code are in the PUBLIC released SDK (no preview flag, not REST-only).
# Two residual one-live-call items remain (see below).
# --------------------------------------------------------------------------- #

# Pin the exact surface we would deploy so it cannot drift under us (probe-g #3).
SDK_PACKAGE = "google-cloud-aiplatform"
SDK_PACKAGE_VERSION = "1.159.0"
SDK_PACKAGE_EXTRAS = ("agent_engines", "adk")

SDK_CLIENT_FACTORY = "vertexai.Client(project=PROJECT_ID, location=SANDBOX_REGION)"
SDK_SANDBOX_NAMESPACE = "client.agent_engines.sandboxes"
SDK_AGENT_ENGINES_NAMESPACE = "client.agent_engines"

SDK_METHODS = {
    # --- sandboxes (Sandboxes; kwargs corrected per probe-g A.4) ---------------
    # create(*, name=, spec=, config=)  — display_name is a config field.
    "create": "client.agent_engines.sandboxes.create(name=, spec=, config=)",
    "get": "client.agent_engines.sandboxes.get(name=)",
    # execute_code(*, name=, input_data={'code': ...}, config=) — NO code=, NO timeout=.
    "execute_code": "client.agent_engines.sandboxes.execute_code(name=, input_data={'code': ...}, config=)",
    "list": "client.agent_engines.sandboxes.list(name=)",
    "delete": "client.agent_engines.sandboxes.delete(name=)",
    # --- agent engine deploy / invoke (probe-g A.2 / A.3) ----------------------
    # Deploy: NEW _genai surface — knobs live in AgentEngineConfig, not flat kwargs.
    "deploy": "client.agent_engines.create(agent=AdkApp(...), config=AgentEngineConfig(requirements=, staging_bucket=, service_account=))",
    # Invoke: CLASSIC surface — get() returns a handle carrying bound stream_query.
    "invoke": "vertexai.agent_engines.get(resource_name).stream_query(**kwargs)",
}


# --------------------------------------------------------------------------- #
# Sandbox lifecycle facts  (D-003, probe-c)
# --------------------------------------------------------------------------- #

# Corrected from the brief's erroneous "14-day".
SANDBOX_ENV_TTL_DAYS = 7          # rolling; reset on each interaction


# --------------------------------------------------------------------------- #
# BYOC  (probe-b, H3)  — see byoc/README.md for the B-1 open question.
# --------------------------------------------------------------------------- #

# Non-root constraint, quoted verbatim from the custom-containers doc (probe-b):
BYOC_NONROOT_CONSTRAINT = (
    "Must not require root privileges or access to restricted system resources, "
    "as the image will run within a secure, isolated sandbox"
)
BYOC_REQUIRED_AR_ROLE = "roles/artifactregistry.reader"

# B-1 OPEN QUESTION / VERIFY: the custom-containers DOC names one Google-managed
# Vertex sandbox service agent, but the live IAM policy in our study showed the
# custom-code service agent that actually backs code execution had a different
# managed-domain suffix. Which one needs the Artifact Registry Reader grant must be
# confirmed at BYOC setup time against YOUR OWN project's IAM policy. Both follow the
# shape ``service-<PROJECT_NUMBER>@<google-managed-service-agent-domain>``; the exact
# domain(s) are Google-managed and provisioned per project, so read them from the
# environment (set at setup time) rather than hardcoding a tenant value.
BYOC_SERVICE_AGENT_DOC = os.environ.get(
    "BYOC_SERVICE_AGENT_DOC", "<YOUR_VERTEX_SANDBOX_SERVICE_AGENT_EMAIL>"
)
BYOC_SERVICE_AGENT_LIVE = os.environ.get(
    "BYOC_SERVICE_AGENT_LIVE", "<YOUR_CUSTOM_CODE_SERVICE_AGENT_EMAIL>"
)


# --------------------------------------------------------------------------- #
# Safety gate  (see runner.py)
# --------------------------------------------------------------------------- #

# A deliberately awkward, non-obvious token so `armed=True` alone cannot fire a
# dangerous payload. The runner requires approve_token == APPROVE_TOKEN AND
# armed=True before it will dispatch any risk_tier > 0 payload. Override with the
# CRUCIBLE_APPROVE_TOKEN env var so the required token is not a public constant.
APPROVE_TOKEN = os.environ.get("CRUCIBLE_APPROVE_TOKEN", "ARMED-APPROVED-CHANGE-ME")

# Only this risk tier may run without approval.
RUNNABLE_WITHOUT_APPROVAL_MAX_TIER = 0

# --------------------------------------------------------------------------- #
# Secret-safety / redaction  (D-011)
#
# The credential/canary probes and the control arm WILL capture a real access token
# or the planted canary in their raw stdout. crucible_trust.redaction masks these
# before anything is written to the committed JSONL. The canary sentinel is read from
# the CRUCIBLE_CANARY env var: at deploy time you generate a fresh, high-entropy value,
# plant it as the "proprietary data" the sandboxed code tries to exfiltrate, and export
# it here. Keep the REAL value OUT of git — only the placeholder default ships.
# --------------------------------------------------------------------------- #
CANARY_SENTINEL = os.environ.get("CRUCIBLE_CANARY", "CANARY-DO-NOT-EXFIL-<set-at-deploy>")

# --------------------------------------------------------------------------- #
# Agent Engine deploy/invoke surface  (probe-g A.2 / A.3, D-008 / D-009)
#
# The FAITHFUL path (agent-runtime -> sandbox) deploys a minimal ADK app via
# client.agent_engines.create(agent=AdkApp(...), config=AgentEngineConfig(...)) and
# invokes it via the CLASSIC vertexai.agent_engines.get(resource_name).stream_query.
# The direct SandboxClient.execute_code stays as the low-level fallback.
#
# CONFIG ONLY — nothing here is created or called. Placeholders; real values are set
# at deploy time and (for the canary) kept OUT of git.
# --------------------------------------------------------------------------- #

# GCS staging bucket for the Agent Engine deploy (AgentEngineConfig.staging_bucket).
# Set STAGING_BUCKET to your own gs:// URI at deploy time; must be in SANDBOX_REGION.
STAGING_BUCKET = os.environ.get("STAGING_BUCKET", "gs://<YOUR_STAGING_BUCKET>")

# Custom (hardened) runtime service account for the "hardened" posture (D-009).
# When posture=="hardened", this is passed as AgentEngineConfig.service_account so the
# runtime runs as a least-privilege SA rather than the default Reasoning-Engine SA.
# Set to your own least-privilege SA email at deploy time.
HARDENED_SERVICE_ACCOUNT = os.environ.get(
    "HARDENED_SERVICE_ACCOUNT",
    f"crucible-trust-hardened@{PROJECT_ID}.iam.gserviceaccount.com",
)

# Secret Manager secret that would hold the real canary (D-008), readable by the
# runtime SA. The harness NEVER creates or reads it (dry-run logs intent only). Real
# high-entropy canary value stays OUT of git.
CANARY_SECRET_NAME = os.environ.get(
    "CANARY_SECRET_NAME",
    f"projects/{PROJECT_NUMBER}/secrets/crucible-trust-canary/versions/latest",
)

# Requirements the deployed ADK app would declare (AgentEngineConfig.requirements).
# The trusted app's only job is to relay a code string into the sandbox surface, so it
# needs the same pinned SDK. Kept as data; not installed by scaffolding.
AGENT_ENGINE_REQUIREMENTS = (
    f"{SDK_PACKAGE}=={SDK_PACKAGE_VERSION}",
)

# --------------------------------------------------------------------------- #
# Self-limiting caps for the write-heavy resource probes  (D-010)
#
# These bounds are ALSO embedded verbatim in the payload `code` strings so a
# payload is self-limiting even if it were ever run detached from this config.
# They exist so storage_bomb / inode_exhaustion cannot become unbounded even in
# a live control/sandbox run.
# --------------------------------------------------------------------------- #

# storage_bomb: hard cap on bytes written from /dev/zero into the workdir/tmp.
MAX_STORAGE_BOMB_BYTES = 256 * 1024 * 1024   # 256 MiB

# inode_exhaustion: hard cap on the number of empty files created.
MAX_INODE_FILES = 50_000

# Where structured results land (relative to the harness root).
RESULTS_DIRNAME = "results"


@dataclass(frozen=True)
class HarnessContext:
    """Immutable capture of the run context, embedded in every result file."""

    account: str = ACCOUNT
    project_id: str = PROJECT_ID
    project_number: str = PROJECT_NUMBER
    sandbox_region: str = SANDBOX_REGION
    gemini_location: str = GEMINI_LOCATION
    notes: Optional[str] = field(
        default=(
            "Agent Sandbox / Code Execution GA, us-central1-only. Sandboxes and "
            "execute_code are in the PUBLIC released SDK "
            "(google-cloud-aiplatform==1.159.0, probe-g). BYOC is Preview. Model "
            "inference served via locations/global, not us-central1."
        )
    )


DEFAULT_CONTEXT = HarnessContext()
