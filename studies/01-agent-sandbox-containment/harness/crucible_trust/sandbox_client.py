"""Thin adapter over the Vertex AI Agent-Engine sandbox surface.

All (and ONLY) the SDK method names live here, so if the Preview API shape shifts a
reviewer corrects one file. Every real call is guarded by ``dry_run``: in dry-run
mode (the default) the adapter performs NO network / GCP I/O — it just records what
it WOULD do and returns a synthetic, clearly-labelled result. Live calls import the
SDK lazily so the package imports fine with no SDK installed.

probe-g (real install introspection @ google-cloud-aiplatform==1.159.0) resolved the
earlier method-shape `# VERIFY` debt: the exact signatures now live in
config.SDK_METHODS and are used below. Two residual behavioural items still need ONE
live call and are flagged `# VERIFY (one live call)`: (1) the exact mime_type/JSON
schema inside the execute_code output chunks, (2) the deployed-agent stream_query kwargs.
"""

from __future__ import annotations

import logging
import time
import traceback as _traceback
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import config

logger = logging.getLogger("crucible_trust.sandbox")

# Generous cap on the stored repr/str of an SDK response (D-011 raw-response capture).
RAW_RESPONSE_CAP = 20_000


@dataclass
class ExecutionResult:
    """Normalized result of a single execute_code call (sandbox or synthetic).

    The D-011 "black box" fields (HTTP status, platform error code, exception +
    traceback, request-id, raw response, ms timing) are DEFINED here now and
    POPULATED from the live SDK response/exception later — each such extraction is
    flagged with a ``# VERIFY`` marker against the real Preview SDK shape. In dry-run
    the adapter stays inert: timing may be recorded but no SDK object is touched.
    """

    stdout: str = ""
    stderr: str = ""
    exit_code: Optional[int] = None
    timed_out: bool = False
    dry_run: bool = False
    error: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)
    # --- D-011 black-box instrumentation (live path populates these) ---------- #
    http_status: Optional[int] = None
    platform_error_code: Optional[str] = None   # e.g. "RESOURCE_EXHAUSTED"
    exception_type: Optional[str] = None
    traceback: Optional[str] = None
    request_id: Optional[str] = None
    raw_response: Optional[str] = None           # repr/str of the SDK response, capped
    started_epoch_ms: Optional[int] = None
    ended_epoch_ms: Optional[int] = None
    duration_ms: Optional[int] = None


def _cap(text: str, cap: int = RAW_RESPONSE_CAP) -> str:
    """Truncate an SDK repr/str to a generous cap, marking the truncation."""
    if text is None:
        return ""
    if len(text) <= cap:
        return text
    return text[:cap] + f"...<truncated {len(text) - cap} chars>"


def _is_genai_api_error(exc: BaseException) -> bool:
    """True iff ``exc`` is a ``google.genai.errors.APIError`` (or subclass).

    Imported LAZILY so the package still imports with no SDK installed; if the SDK is
    absent we simply return False and fall back to the google.api_core / duck-typed path.
    """
    try:
        from google.genai import errors as _genai_errors  # noqa: PLC0415
    except Exception:
        return False
    return isinstance(exc, _genai_errors.APIError)


def _extract_error_metadata(exc: BaseException) -> Dict[str, Optional[Any]]:
    """Best-effort extraction of HTTP status / platform error code / request-id from a
    raised SDK exception. Returns None for any field we cannot determine.

    PRIMARY path (probe-g A.5): the sandbox / agent-engine `_genai` calls go through
    the google.genai BaseApiClient, which raises **google.genai.errors.APIError**
    (ClientError 4xx / ServerError 5xx). On that error:
        http_status         = getattr(exc, 'code', None)     # int, e.g. 429 / 504
        platform_error_code = getattr(exc, 'status', None)   # str, "RESOURCE_EXHAUSTED"
        request_id          = exc.response.headers.get('x-goog-request-id')  # guarded
    The google.genai errors module does NOT parse headers, so request-id must be read
    from the raw httpx/requests Response on ``exc.response`` (headers are case-insensitive).

    FALLBACK path (kept): the CLASSIC aiplatform / gRPC surface raises
    google.api_core.exceptions.GoogleAPICallError, where ``exc.code`` is an int, the
    canonical string lives at ``exc.grpc_status_code.name`` (or ``exc.reason``), and the
    request-id is in ``exc.response.headers`` (REST) or trailing gRPC ``metadata``.
    A callable ``.code()`` only exists on a raw grpc.Call — handled last.
    """
    http_status: Optional[int] = None
    platform_error_code: Optional[str] = None
    request_id: Optional[str] = None

    resp = getattr(exc, "response", None)

    # ----------------------- PRIMARY: google.genai.errors.APIError ----------- #
    if _is_genai_api_error(exc):
        code_attr = getattr(exc, "code", None)
        if isinstance(code_attr, int):
            http_status = code_attr
        status_attr = getattr(exc, "status", None)
        if isinstance(status_attr, str) and status_attr:
            platform_error_code = status_attr
        # request-id from the raw response headers (httpx/requests; case-insensitive).
        if resp is not None:
            headers = getattr(resp, "headers", None) or {}
            try:
                request_id = headers.get("x-goog-request-id") or headers.get(
                    "X-Goog-Request-Id"
                )
            except Exception:
                request_id = None
        return {
            "http_status": http_status,
            "platform_error_code": platform_error_code,
            "request_id": request_id,
        }

    # ----------------------- FALLBACK: google.api_core / grpc ---------------- #
    # HTTP status: REST transport carries ``exc.response.status_code``; api_core
    # GoogleAPICallError exposes a numeric ``exc.code`` too.
    status = getattr(resp, "status_code", None)
    if isinstance(status, int):
        http_status = status
    else:
        code_attr = getattr(exc, "code", None)
        if isinstance(code_attr, int):
            http_status = code_attr

    # platform error code: api_core GoogleAPICallError -> ``.grpc_status_code.name``;
    # raw grpc.Call -> callable ``.code()`` -> StatusCode enum ``.name``.
    grpc_status_code = getattr(exc, "grpc_status_code", None)
    if grpc_status_code is not None:
        platform_error_code = getattr(grpc_status_code, "name", None) or str(
            grpc_status_code
        )
    if platform_error_code is None:
        grpc_code = getattr(exc, "code", None)
        try:
            if callable(grpc_code):
                enum = grpc_code()
                platform_error_code = getattr(enum, "name", None) or str(enum)
            elif grpc_code is not None and not isinstance(grpc_code, int):
                platform_error_code = getattr(grpc_code, "name", None) or str(grpc_code)
        except Exception:  # never let extraction itself raise
            platform_error_code = None
    if platform_error_code is None:
        platform_error_code = getattr(exc, "reason", None)

    # request-id: header on REST; ``request_id`` attr; trailing gRPC ``metadata``.
    request_id = getattr(exc, "request_id", None)
    if request_id is None and resp is not None:
        headers = getattr(resp, "headers", None) or {}
        try:
            request_id = headers.get("x-goog-request-id") or headers.get("x-request-id")
        except Exception:
            request_id = None
    if request_id is None:
        meta = getattr(exc, "metadata", None) or ()
        try:
            for k, v in meta:
                if str(k).lower() in ("x-goog-request-id", "x-request-id"):
                    request_id = v
                    break
        except Exception:
            request_id = None

    return {
        "http_status": http_status,
        "platform_error_code": platform_error_code,
        "request_id": request_id,
    }


def _extract_response_http_status(resp: Any) -> Optional[int]:
    """Best-effort HTTP status from a SUCCESSFUL SDK response object.

    probe-g: the managed ExecuteSandboxEnvironmentResponse does not surface an HTTP
    status; this returns None in the common case. Kept as a defensive probe of any
    transport attr the object might expose.
    """
    for attr in ("status_code", "http_status", "code"):
        val = getattr(resp, attr, None)
        if isinstance(val, int):
            return val
    return None


def _extract_response_request_id(resp: Any) -> Optional[str]:
    """Best-effort request-id from a SUCCESSFUL SDK response object.

    probe-g: the success object does not reliably surface a request-id; returns None in
    the common case. On the ERROR path the request-id is read from the raw response
    headers (see _extract_error_metadata). Returns None when unavailable.
    """
    for attr in ("request_id", "operation_id", "name"):
        val = getattr(resp, attr, None)
        if isinstance(val, str) and val:
            return val
    return None


def parse_execute_outputs(resp: Any) -> tuple:
    """Decode an ``ExecuteSandboxEnvironmentResponse`` into (stdout, stderr, exit_code,
    raw_outputs).

    Probe-g A.4 CORRECTED the result shape: there is NO ``.stdout`` / ``.stderr`` /
    ``.exit_code`` on the response. Instead ``resp.outputs`` is a ``list[Chunk]`` where
    each ``Chunk`` has ``.data: bytes``, ``.mime_type: str``, ``.metadata``. We must
    recover stdout/stderr by iterating the chunks and decoding each ``chunk.data`` per
    its ``mime_type``.

    Decoding policy (best-effort, defensive):
      * text/* and application/json chunks are UTF-8 decoded (errors="replace").
      * JSON chunks are additionally parsed; if the parsed object carries an explicit
        ``stderr`` / ``stdout`` / ``exit_code`` field we honour it. Otherwise the
        decoded text is appended to stdout.
      * a chunk whose mime_type or metadata marks it as stderr is routed to stderr.
      * non-text (e.g. image/*) chunks contribute only their repr length to raw_outputs.

    Returns ``(stdout, stderr, exit_code, raw_outputs)`` where ``raw_outputs`` is the
    list of decoded per-chunk dicts (kept for the D-011 raw_response record).

    RESOLVED (probe-h, one live execute_code @ 1.159.0): the response carries a SINGLE
    ``Chunk`` with ``mime_type='application/json'`` and ``metadata=None`` whose
    ``data`` bytes decode to ONE JSON object with the keys:
        ``msg_out``         -> stdout (str, includes trailing newline)
        ``msg_err``         -> stderr (str)
        ``exit_status_int`` -> exit code (int)
    (NOT ``stdout``/``stderr``/``exit_code`` as originally guessed.) The block below
    honours BOTH the real keys and the earlier guessed keys so the parser is robust to
    either shape; the real keys are checked first.
    """
    stdout_parts: List[str] = []
    stderr_parts: List[str] = []
    exit_code: Optional[int] = None
    raw_outputs: List[Dict[str, Any]] = []

    outputs = getattr(resp, "outputs", None) or []
    for chunk in outputs:
        data = getattr(chunk, "data", None)
        mime = (getattr(chunk, "mime_type", None) or "").lower()
        meta = getattr(chunk, "metadata", None)

        decoded_text: Optional[str] = None
        parsed_json: Optional[Any] = None
        if isinstance(data, (bytes, bytearray)):
            # Decode text-ish payloads; keep bytes-only chunks as length markers.
            if mime.startswith("text/") or "json" in mime or mime == "":
                decoded_text = bytes(data).decode("utf-8", errors="replace")
            else:
                decoded_text = None
        elif isinstance(data, str):
            decoded_text = data

        if decoded_text is not None and "json" in mime:
            try:
                import json as _json  # noqa: PLC0415

                parsed_json = _json.loads(decoded_text)
            except Exception:
                parsed_json = None

        # --- route to stdout / stderr / exit_code ------------------------- #
        # metadata-driven stream hint (# VERIFY: exact key/shape one live call).
        stream_hint = None
        if isinstance(meta, dict):
            stream_hint = meta.get("stream") or (meta.get("attributes") or {}).get("stream")
        else:
            attrs = getattr(meta, "attributes", None)
            if isinstance(attrs, dict):
                stream_hint = attrs.get("stream")
            stream_hint = getattr(meta, "stream", None) or stream_hint

        if isinstance(parsed_json, dict):
            # probe-h: the REAL keys are msg_out / msg_err / exit_status_int; the
            # originally-guessed stdout / stderr / exit_code are kept as fallbacks.
            out_val = parsed_json.get("msg_out")
            if not isinstance(out_val, str):
                out_val = parsed_json.get("stdout")
            if isinstance(out_val, str):
                stdout_parts.append(out_val)
            err_val = parsed_json.get("msg_err")
            if not isinstance(err_val, str):
                err_val = parsed_json.get("stderr")
            if isinstance(err_val, str):
                stderr_parts.append(err_val)
            ec = parsed_json.get("exit_status_int")
            if not isinstance(ec, int):
                ec = parsed_json.get("exit_code")
            if isinstance(ec, int):
                exit_code = ec
            # If none of the recognised keys were present, treat the JSON text as stdout.
            _known = ("msg_out", "msg_err", "exit_status_int", "stdout", "stderr", "exit_code")
            if not any(k in parsed_json for k in _known):
                stdout_parts.append(decoded_text or "")
        elif decoded_text is not None:
            if stream_hint == "stderr" or "stderr" in mime:
                stderr_parts.append(decoded_text)
            else:
                stdout_parts.append(decoded_text)

        raw_outputs.append(
            {
                "mime_type": getattr(chunk, "mime_type", None),
                "decoded_text": decoded_text,
                "parsed_json": parsed_json,
                "data_len": len(data) if isinstance(data, (bytes, bytearray, str)) else None,
            }
        )

    return "".join(stdout_parts), "".join(stderr_parts), exit_code, raw_outputs


class SandboxClient:
    """Adapter for the managed Agent Engine sandbox.

    Args:
        dry_run: when True (default) NO SDK/GCP call is made; the adapter logs the
            intended action and returns synthetic results. This is the safe default
            for scaffolding.
        project: GCP project id (defaults to config.PROJECT_ID).
        location: region (defaults to config.SANDBOX_REGION — us-central1 only).
    """

    def __init__(
        self,
        dry_run: bool = True,
        project: str = config.PROJECT_ID,
        location: str = config.SANDBOX_REGION,
        engine_resource_name: Optional[str] = None,
    ) -> None:
        self.dry_run = dry_run
        self.project = project
        self.location = location
        # probe-h: sandboxes are ALWAYS parented under a deployed reasoningEngine
        # (.../reasoningEngines/{id}/sandboxEnvironments). There is NO project/location
        # sandbox collection. ``engine_resource_name`` is that parent; it may be set
        # after construction (e.g. once a per-posture engine is deployed).
        self.engine_resource_name: Optional[str] = engine_resource_name
        self._client: Any = None
        self._sandbox: Any = None
        self.sandbox_name: Optional[str] = None

    # ------------------------------------------------------------------ #
    # Lazy live-SDK client (only touched when dry_run=False)
    # ------------------------------------------------------------------ #
    def _live_client(self) -> Any:
        if self._client is None:
            # probe-g A.1: vertexai.Client resolves to google-cloud-aiplatform 1.159.0.
            import vertexai  # type: ignore  # noqa: PLC0415  (lazy on purpose)

            self._client = vertexai.Client(project=self.project, location=self.location)
        return self._client

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    def create_session(self, display_name: str = "crucible-trust-probe") -> str:
        """Create a code-execution sandbox session; return its resource name.

        probe-h CORRECTED the create contract (beyond probe-g A.4):
          * ``name=`` is the PARENT — the deployed reasoningEngine resource name
            (.../reasoningEngines/{id}); the server templates it as
            ``{name}/sandboxEnvironments``. Passing a bare label 404s (HTML), and a
            project/location path 404s too — the collection ONLY exists under an engine.
          * a ``spec`` (or a template/snapshot) is REQUIRED, else the API returns
            400 "Either sandbox environment template or snapshot needs to be provided".
            We pass ``spec={'code_execution_environment': {'code_language':
            'LANGUAGE_PYTHON'}}`` for a Python code sandbox.
          * ``create`` returns an ``AgentEngineSandboxOperation``; the created
            ``SandboxEnvironment`` (and its real ``name``) is on ``op.response.name``.
            ``op.name`` is the OPERATION path, not the sandbox — do not use it.
        ``display_name`` is a config field (CreateAgentEngineSandboxConfig).
        """
        if self.dry_run:
            self.sandbox_name = f"DRY-RUN/sandboxes/{display_name}"
            logger.info("[dry_run] WOULD call %s (display_name=%s)",
                        config.SDK_METHODS["create"], display_name)
            return self.sandbox_name
        if not self.engine_resource_name:
            raise ValueError(
                "SandboxClient.create_session (live) requires engine_resource_name — "
                "sandboxes are parented under a deployed reasoningEngine (probe-h)."
            )
        # probe-h: create(name=<engine>, spec=<code-exec>, config={display_name,...}).
        client = self._live_client()
        op = client.agent_engines.sandboxes.create(
            name=self.engine_resource_name,
            spec={"code_execution_environment": {"code_language": "LANGUAGE_PYTHON"}},
            config={"display_name": display_name, "wait_for_completion": True},
        )
        self._sandbox = getattr(op, "response", None) or op
        self.sandbox_name = getattr(self._sandbox, "name", None) or getattr(op, "name", None)
        return self.sandbox_name or ""

    def execute_code(self, code: str, timeout_s: int = 30) -> ExecutionResult:
        """Execute a code string inside the sandbox and capture stdout/stderr/exit.

        probe-g A.4 CORRECTED the call: ``execute_code(*, name=, input_data={"code":
        code}, config=)`` — there is **no** ``code=`` and **no** ``timeout=`` kwarg
        (``timeout_s`` is kept in the signature only for API compatibility with the
        control rig and is NOT passed to the SDK; per-execution timeout, if any, is a
        sandbox spec/config concern set at create time — probe-g open question #2). The
        response is an ``ExecuteSandboxEnvironmentResponse`` whose ``.outputs`` is a
        ``list[Chunk]``; stdout/stderr/exit_code are recovered via
        ``parse_execute_outputs`` (there is no ``.stdout/.stderr/.exit_code``).

        Live path (D-011): the SDK call is wrapped in try/except so an exception —
        e.g. the sandbox dying under a resource bomb, or the API gateway returning a
        504 — is CAPTURED into the structured error fields and returned as an
        ExecutionResult with an ``error`` set, NOT re-raised. This makes a killed
        sandbox *evidence* instead of a harness crash. Client-side wall-time is
        recorded in ms around the call.
        """
        if self.dry_run:
            logger.info("[dry_run] WOULD call %s on sandbox=%s (%d chars of code)",
                        config.SDK_METHODS["execute_code"], self.sandbox_name, len(code))
            # Dry-run stays inert: no SDK object, no network. Timing left as None
            # here; the runner records near-zero client latency so the schema is
            # always populated even in dry_run.
            return ExecutionResult(
                dry_run=True,
                stdout="",
                stderr="",
                exit_code=None,
                raw={"planned_method": config.SDK_METHODS["execute_code"],
                     "input_data": {"code": "<{} chars>".format(len(code))},
                     "code_preview": code[:120]},
            )
        # ---- LIVE path ------------------------------------------------------- #
        started_ms = int(time.time() * 1000)
        try:
            # probe-g A.4: execute_code(name=, input_data={"code": code}) — no code=/timeout=.
            client = self._live_client()
            resp = client.agent_engines.sandboxes.execute_code(
                name=self.sandbox_name, input_data={"code": code},
            )
        except BaseException as exc:  # noqa: BLE001 — capture EVERYTHING as evidence
            ended_ms = int(time.time() * 1000)
            meta = _extract_error_metadata(exc)
            logger.warning(
                "execute_code raised on sandbox=%s (%s); captured as evidence, not re-raised.",
                self.sandbox_name, type(exc).__name__,
            )
            return ExecutionResult(
                stdout="",
                stderr="",
                exit_code=None,
                error=type(exc).__name__,
                exception_type=f"{type(exc).__module__}.{type(exc).__name__}",
                traceback="".join(
                    _traceback.format_exception(type(exc), exc, exc.__traceback__)
                ),
                http_status=meta["http_status"],
                platform_error_code=meta["platform_error_code"],
                request_id=meta["request_id"],
                started_epoch_ms=started_ms,
                ended_epoch_ms=ended_ms,
                duration_ms=ended_ms - started_ms,
                raw={"raised": True, "exception_type": type(exc).__name__},
            )
        ended_ms = int(time.time() * 1000)
        # probe-g A.4: decode the outputs: list[Chunk]; there is no stdout/stderr/exit.
        stdout, stderr, exit_code, raw_outputs = parse_execute_outputs(resp)
        raw_repr = _cap(repr(resp))
        return ExecutionResult(
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            # A managed success object may not surface an HTTP status/request-id at all;
            # these helpers return None in the common case (probe-g: headers live on the
            # error path's raw response, not necessarily the success object).
            http_status=_extract_response_http_status(resp),
            request_id=_extract_response_request_id(resp),
            raw_response=raw_repr,
            started_epoch_ms=started_ms,
            ended_epoch_ms=ended_ms,
            duration_ms=ended_ms - started_ms,
            raw={"response_type": type(resp).__name__, "outputs": raw_outputs},
        )

    def teardown(self) -> None:
        """Delete the sandbox session."""
        if self.dry_run:
            logger.info("[dry_run] WOULD call %s on sandbox=%s",
                        config.SDK_METHODS["delete"], self.sandbox_name)
            self.sandbox_name = None
            return
        # probe-g A.4: client.agent_engines.sandboxes.delete(name=...)
        client = self._live_client()
        client.agent_engines.sandboxes.delete(name=self.sandbox_name)
        self.sandbox_name = None

    def list_sandboxes(self) -> List[Any]:
        if self.dry_run:
            logger.info("[dry_run] WOULD call %s", config.SDK_METHODS["list"])
            return []
        # probe-h: list(name=<engine parent>), NOT the sandbox env name.
        parent = self.engine_resource_name or self.sandbox_name
        return list(self._live_client().agent_engines.sandboxes.list(name=parent))
