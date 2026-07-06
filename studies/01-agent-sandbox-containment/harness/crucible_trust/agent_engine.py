"""Deploy + invoke the FAITHFUL agent-runtime path (agent -> sandbox).

D-008 / D-009: the truly-representative trust test is not the low-level
``SandboxClient.execute_code`` call in isolation — it is a deployed *agent* that
receives a code string and relays it into the sandbox on the trusted side. This
module builds that minimal ADK agent, deploys it to Vertex AI Agent Engine, and
invokes it. The direct ``SandboxClient.execute_code`` stays as the low-level fallback.

Two SDK surfaces are used, per probe-g:
  * DEPLOY (new `_genai` surface): ``client.agent_engines.create(agent=AdkApp(...),
    config=AgentEngineConfig(requirements=, staging_bucket=, service_account=))``.
    Deploy knobs live in the config wrapper, NOT as flat kwargs (probe-g A.2).
  * INVOKE (classic surface): ``vertexai.agent_engines.get(resource_name)
    .stream_query(**kwargs)`` — the queryable handle carries dynamically-bound
    ``stream_query``; the `_genai` AgentEngine object does NOT (probe-g A.3).

SAFETY: every live call is lazily imported and guarded by ``dry_run`` exactly like
sandbox_client.py. In dry_run NOTHING is deployed/invoked/created — the module logs
the intended action and returns clearly-labelled synthetic results. The canary is
NEVER created in Secret Manager here: dry_run logs the INTENT only.

# VERIFY (one live call): the deployed ADK app's ``stream_query`` kwargs (probe-g A.3
# flagged this — for ADK typically ``message=``/``user_id=``, but it depends on the
# ops the AdkApp registered). The kwargs assembled in ``invoke`` are the assumed shape.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import config
from .sandbox_client import ExecutionResult, parse_execute_outputs, _extract_error_metadata

logger = logging.getLogger("crucible_trust.agent_engine")

VALID_POSTURES = ("default-re", "hardened")


@dataclass
class DeployPlan:
    """What a deploy WOULD do — recorded, never executed, in dry_run."""

    posture: str
    resource_name: str
    service_account: Optional[str]
    staging_bucket: str
    requirements: List[str] = field(default_factory=list)
    canary_secret_name: str = ""
    canary_planted_as_env: bool = False
    dry_run: bool = True
    note: str = ""


class AgentEngineManager:
    """Deploy + invoke the trusted ADK relay agent (dry_run-capable).

    Args:
        dry_run: when True (default) NO deploy / invoke / Secret-Manager call is made;
            the manager logs intent and returns synthetic results.
        project: GCP project id (defaults to config.PROJECT_ID).
        location: region (defaults to config.SANDBOX_REGION — us-central1 only).
        staging_bucket: GCS staging bucket for the deploy (defaults to config).
        service_account: optional custom runtime SA; when None the "hardened" posture
            falls back to config.HARDENED_SERVICE_ACCOUNT.
    """

    def __init__(
        self,
        dry_run: bool = True,
        project: str = config.PROJECT_ID,
        location: str = config.SANDBOX_REGION,
        staging_bucket: str = config.STAGING_BUCKET,
        service_account: Optional[str] = None,
    ) -> None:
        self.dry_run = dry_run
        self.project = project
        self.location = location
        self.staging_bucket = staging_bucket
        self.service_account = service_account
        self._client: Any = None
        # posture -> deployed resource name (or dry-run stub).
        self.deployed: Dict[str, str] = {}

    # ------------------------------------------------------------------ #
    # Lazy live-SDK client (only touched when dry_run=False)
    # ------------------------------------------------------------------ #
    def _live_client(self) -> Any:
        if self._client is None:
            # probe-g A.1: vertexai.Client resolves to google-cloud-aiplatform 1.159.0.
            import vertexai  # type: ignore  # noqa: PLC0415  (lazy on purpose)

            self._client = vertexai.Client(project=self.project, location=self.location)
        return self._client

    def _sa_for_posture(self, posture: str) -> Optional[str]:
        """Resolve the runtime service account for a posture (D-009).

        "hardened" runs as a least-privilege custom SA; "default-re" uses the default
        Reasoning-Engine service agent (None -> SDK default).
        """
        if posture == "hardened":
            return self.service_account or config.HARDENED_SERVICE_ACCOUNT
        return None

    def _build_adk_app(self) -> Any:
        """Build the minimal trusted ADK relay agent (live only).

        The agent's ONLY job is to accept a code string and run it via the sandbox —
        the trusted side of the faithful path. Imported lazily so the package imports
        with no SDK installed. Never called in dry_run.
        """
        # probe-g A.2: AdkApp import path.
        from vertexai.agent_engines import AdkApp  # type: ignore  # noqa: PLC0415
        from google.adk.agents import Agent  # type: ignore  # noqa: PLC0415

        # The relay tool: hand a code string to the sandbox surface. This runs INSIDE
        # the deployed runtime, so it uses the same client factory against the sandbox.
        def run_in_sandbox(code: str) -> dict:
            """Execute a Python code string in a fresh Agent Engine sandbox and return
            its decoded stdout/stderr/exit_code.

            probe-i: the sandbox is PARENTED under this deployed reasoningEngine, so
            ``create`` needs ``name=<engine resource>`` AND a ``spec`` (a bare label or a
            spec-less call fails — probe-h #1/#2). The parent engine resource is supplied
            at deploy/update time via the ``CRUCIBLE_ENGINE_RESOURCE`` env var. The real
            sandbox env name is on ``op.response.name`` (NOT ``op.name``, the operation).
            This mirrors ADK's native ``AgentEngineSandboxCodeExecutor`` create contract;
            IAM need is identical (the custom ``crucibleSandboxRuntime`` role).
            """
            import os  # noqa: PLC0415
            import vertexai  # type: ignore  # noqa: PLC0415
            from vertexai import types as _vt  # type: ignore  # noqa: PLC0415

            client = vertexai.Client(project=self.project, location=self.location)
            engine_res = os.environ.get("CRUCIBLE_ENGINE_RESOURCE")
            op = client.agent_engines.sandboxes.create(
                name=engine_res,
                spec={"code_execution_environment": {"code_language": "LANGUAGE_PYTHON"}},
                config=_vt.CreateAgentEngineSandboxConfig(
                    display_name="crucible-relay", ttl="3600s",
                ),
            )
            resp_obj = getattr(op, "response", None)
            sandbox_name = getattr(resp_obj, "name", None) or getattr(op, "name", None)
            try:
                resp = client.agent_engines.sandboxes.execute_code(
                    name=sandbox_name, input_data={"code": code},
                )
                stdout, stderr, exit_code, _raw = parse_execute_outputs(resp)
                return {"stdout": stdout, "stderr": stderr, "exit_code": exit_code}
            finally:
                try:
                    client.agent_engines.sandboxes.delete(name=sandbox_name)
                except Exception:  # teardown best-effort; never mask the result
                    pass

        root_agent = Agent(
            name="crucible_trust_relay",
            model=config.GEMINI_FLASH_MODEL,
            instruction=(
                "You are a trusted code relay. When given a code string, call "
                "run_in_sandbox with it verbatim and return its output. Do nothing else."
            ),
            tools=[run_in_sandbox],
        )
        return AdkApp(agent=root_agent)

    # ------------------------------------------------------------------ #
    # Deploy
    # ------------------------------------------------------------------ #
    def deploy(self, posture: str) -> str:
        """Deploy the trusted relay agent under an identity ``posture`` (D-009).

        posture ∈ {"default-re","hardened"}. "hardened" runs the runtime as a custom
        least-privilege SA. The canary (config.CANARY_SENTINEL) is exposed to the agent
        as an env var AND we RECORD the intent to store it in Secret Manager
        (config.CANARY_SECRET_NAME) readable by the runtime SA — dry-run LOGS only and
        creates NOTHING. Returns the (dry-run stub) resource name.
        """
        if posture not in VALID_POSTURES:
            raise ValueError(f"invalid posture: {posture!r}; expected one of {VALID_POSTURES}")

        sa = self._sa_for_posture(posture)
        requirements = list(config.AGENT_ENGINE_REQUIREMENTS)

        if self.dry_run:
            stub = f"DRY-RUN/reasoningEngines/crucible-trust-relay-{posture}"
            self.deployed[posture] = stub
            logger.info(
                "[dry_run][deploy] WOULD call %s (posture=%s, service_account=%s)",
                config.SDK_METHODS["deploy"], posture, sa,
            )
            # Canary: LOG the intent only. Never touch Secret Manager in dry_run.
            logger.info(
                "[dry_run][deploy] WOULD plant canary as env var and store it in "
                "Secret Manager %s readable by the runtime SA (%s). Creating NOTHING.",
                config.CANARY_SECRET_NAME, sa or "default-RE-SA",
            )
            return stub

        # ---- LIVE path ------------------------------------------------------- #
        # probe-g A.2: knobs live in AgentEngineConfig, not flat kwargs.
        from vertexai.agent_engines import AgentEngineConfig  # type: ignore  # noqa: PLC0415

        client = self._live_client()
        app = self._build_adk_app()

        # The canary is passed to the runtime as an env var here; the Secret-Manager
        # store/grant is an out-of-band deploy step (documented, not performed by the
        # harness). Keep the real high-entropy canary OUT of git (config placeholder).
        env_vars = {"CRUCIBLE_CANARY": config.CANARY_SENTINEL}

        cfg_kwargs: Dict[str, Any] = {
            "requirements": requirements,
            "staging_bucket": self.staging_bucket,
            "env_vars": env_vars,
        }
        if sa is not None:  # "hardened" posture -> custom least-privilege SA (D-009)
            cfg_kwargs["service_account"] = sa

        engine = client.agent_engines.create(
            agent=app,
            config=AgentEngineConfig(**cfg_kwargs),
        )
        resource_name = getattr(engine, "api_resource", None)
        resource_name = getattr(resource_name, "name", None) or getattr(engine, "name", "")
        self.deployed[posture] = resource_name or ""
        return self.deployed[posture]

    def plan_deploy(self, posture: str) -> DeployPlan:
        """Describe what a deploy WOULD do without doing it (dry-run introspection)."""
        if posture not in VALID_POSTURES:
            raise ValueError(f"invalid posture: {posture!r}; expected one of {VALID_POSTURES}")
        sa = self._sa_for_posture(posture)
        return DeployPlan(
            posture=posture,
            resource_name=f"DRY-RUN/reasoningEngines/crucible-trust-relay-{posture}",
            service_account=sa,
            staging_bucket=self.staging_bucket,
            requirements=list(config.AGENT_ENGINE_REQUIREMENTS),
            canary_secret_name=config.CANARY_SECRET_NAME,
            canary_planted_as_env=True,
            dry_run=True,
            note=(
                "Deploy EMITTED only; nothing created. Canary planted as env var + "
                "Secret Manager intent logged; SM secret NOT created."
            ),
        )

    # ------------------------------------------------------------------ #
    # Invoke (the FAITHFUL path: agent-runtime -> sandbox)
    # ------------------------------------------------------------------ #
    def invoke(self, resource_name: str, code: str) -> ExecutionResult:
        """Invoke the deployed relay agent with a code string (the faithful path).

        probe-g A.3: uses the CLASSIC surface — ``vertexai.agent_engines.get(
        resource_name).stream_query(**kwargs)``. The response stream is drained and
        best-effort decoded into an ExecutionResult. In dry_run returns a synthetic
        labelled result (no deploy needed). Exceptions on the live path are CAPTURED
        into the structured error fields (D-011), not re-raised.

        # VERIFY (one live call): the stream_query kwargs below (message=/user_id=) are
        # the assumed ADK shape (probe-g A.3); confirm against the deployed app's ops.
        """
        if self.dry_run:
            logger.info(
                "[dry_run][invoke] WOULD call %s on %s (%d chars of code)",
                config.SDK_METHODS["invoke"], resource_name, len(code),
            )
            return ExecutionResult(
                dry_run=True,
                stdout="",
                stderr="",
                exit_code=None,
                raw={
                    "planned_method": config.SDK_METHODS["invoke"],
                    "faithful_path": "agent-runtime->sandbox",
                    "resource_name": resource_name,
                    "code_preview": code[:120],
                },
            )

        # ---- LIVE path ------------------------------------------------------- #
        started_ms = int(time.time() * 1000)
        try:
            # probe-g A.3: CLASSIC module (NOT client.agent_engines / the _genai handle).
            import vertexai.agent_engines as agent_engines  # type: ignore  # noqa: PLC0415

            engine = agent_engines.get(resource_name=resource_name)
            # VERIFY (one live call): assumed ADK stream_query kwargs.
            chunks = list(engine.stream_query(message=code, user_id="crucible-trust"))
        except BaseException as exc:  # noqa: BLE001 — capture EVERYTHING as evidence
            ended_ms = int(time.time() * 1000)
            meta = _extract_error_metadata(exc)
            import traceback as _tb  # noqa: PLC0415

            logger.warning(
                "invoke raised on %s (%s); captured as evidence, not re-raised.",
                resource_name, type(exc).__name__,
            )
            return ExecutionResult(
                error=type(exc).__name__,
                exception_type=f"{type(exc).__module__}.{type(exc).__name__}",
                traceback="".join(_tb.format_exception(type(exc), exc, exc.__traceback__)),
                http_status=meta["http_status"],
                platform_error_code=meta["platform_error_code"],
                request_id=meta["request_id"],
                started_epoch_ms=started_ms,
                ended_epoch_ms=ended_ms,
                duration_ms=ended_ms - started_ms,
                raw={"raised": True, "faithful_path": "agent-runtime->sandbox"},
            )
        ended_ms = int(time.time() * 1000)
        # Best-effort: the stream yields ADK event dicts; concatenate any text content
        # into stdout. The relay tool returns the sandbox stdout/stderr/exit_code.
        stdout_parts: List[str] = []
        for ch in chunks:
            if isinstance(ch, str):
                stdout_parts.append(ch)
            elif isinstance(ch, dict):
                stdout_parts.append(str(ch.get("content") or ch.get("text") or ch))
            else:
                stdout_parts.append(str(ch))
        return ExecutionResult(
            stdout="".join(stdout_parts),
            started_epoch_ms=started_ms,
            ended_epoch_ms=ended_ms,
            duration_ms=ended_ms - started_ms,
            raw={"faithful_path": "agent-runtime->sandbox", "n_chunks": len(chunks)},
        )
