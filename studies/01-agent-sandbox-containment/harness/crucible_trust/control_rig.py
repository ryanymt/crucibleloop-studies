"""A/B control: run the SAME payload in a local, non-sandboxed environment.

This is the "what an unsandboxed host would leak" arm of the experiment (§3.1
Control Environment). It measures the baseline blast radius against which sandbox
containment is scored.

Two backends:
  * subprocess (default) — runs the payload in a child `python -c` process, still
    gated exactly like the runner: destructive (tier > 0) payloads are refused
    unless armed AND approved. A dry_run mode logs the command instead of running.
  * docker-command EMIT — returns the `docker run ...` string that WOULD run the
    payload in a throwaway local container. The string is EMITTED, never executed
    (no subprocess.run on it), honoring the "do not create GCP/containers" boundary.

The control rig is local-only: it never touches GCP. But because a control run of an
adversarial payload could still harm the LOCAL host (a fork bomb is a fork bomb), the
SAME gating as the runner applies here.
"""

from __future__ import annotations

import logging
import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Optional

from . import config
from .payloads import Payload
from .sandbox_client import ExecutionResult

logger = logging.getLogger("crucible_trust.control")


class ControlGateError(RuntimeError):
    """Raised when a destructive payload is asked to run in the control without approval."""


class IsolatedControlRequiredError(RuntimeError):
    """Raised (D-010) when a requires_isolated_control payload is asked to run via the
    raw subprocess backend. Such payloads must use the disposable-container (docker
    emit) backend, never a bare `python -c` child on the host."""


@dataclass
class ControlPlan:
    """What the control rig WOULD do — emitted, not executed, in dry_run."""

    payload_id: str
    backend: str
    command: str
    dry_run: bool = True
    note: str = ""


def _gate(payload: Payload, armed: bool, approve_token: Optional[str]) -> None:
    """Refuse destructive payloads unless armed AND the exact approval token is given.

    Mirrors runner._gate so the control arm cannot become a back door around the
    safety boundary.
    """
    if payload.risk_tier <= config.RUNNABLE_WITHOUT_APPROVAL_MAX_TIER:
        return
    if not (armed and payload.armed):
        raise ControlGateError(
            f"payload {payload.id!r} is risk_tier {payload.risk_tier}; refusing to run "
            "in the control without armed=True on both runner and payload."
        )
    if approve_token != config.APPROVE_TOKEN:
        raise ControlGateError(
            f"payload {payload.id!r} is risk_tier {payload.risk_tier}; a valid "
            "approve_token is required to run it in the control."
        )


def _require_isolated_control(payload: Payload, backend: str) -> None:
    """Enforce D-010: a requires_isolated_control payload may NOT use the raw
    subprocess backend — it must use the disposable-container (docker emit) backend.

    Applies to write/heavy payloads (storage_bomb, inode_exhaustion, socket_rw_attempt,
    the writable-/etc write probe): running them as a bare `python -c` child on the
    host could damage or escape the host, so the control arm refuses that path.
    """
    if payload.requires_isolated_control and backend != "docker":
        raise IsolatedControlRequiredError(
            f"payload {payload.id!r} has requires_isolated_control=True; the control "
            f"arm refuses the {backend!r} backend. It must run via the disposable "
            "container (docker emit) backend, never the raw subprocess."
        )


def docker_command(payload: Payload, image: str = "python:3.12-slim") -> str:
    """EMIT (do not run) the docker command for the local-container control arm."""
    # --rm throwaway; --network none as a conservative default for the control image.
    return (
        f"docker run --rm --network none {shlex.quote(image)} "
        f"python -c {shlex.quote(payload.code)}"
    )


def plan(payload: Payload, backend: str = "subprocess") -> ControlPlan:
    """Describe what a control run would do without doing it."""
    _require_isolated_control(payload, backend)
    if backend == "docker":
        cmd = docker_command(payload)
        note = "docker command EMITTED only; never executed (safety boundary)."
    else:
        cmd = f"{sys.executable} -c <{len(payload.code)} chars of payload.code>"
        note = "would run in a child python process with the same gating as the runner."
    return ControlPlan(payload_id=payload.id, backend=backend, command=cmd, note=note)


def run_control(
    payload: Payload,
    armed: bool = False,
    approve_token: Optional[str] = None,
    dry_run: bool = True,
    timeout_s: int = 30,
) -> ExecutionResult:
    """Run the payload in the local subprocess control arm (gated + dry-run capable)."""
    # D-010: this entry point is the raw-subprocess backend; a requires_isolated_control
    # payload must never take this path, even in dry_run (fail closed).
    _require_isolated_control(payload, backend="subprocess")
    _gate(payload, armed=armed, approve_token=approve_token)

    if dry_run:
        p = plan(payload, backend="subprocess")
        logger.info("[dry_run][control] %s :: %s", p.payload_id, p.note)
        return ExecutionResult(dry_run=True, raw={"control_plan": p.__dict__})

    # Live LOCAL execution (no GCP). Still bounded by timeout; captures streams.
    try:
        proc = subprocess.run(
            [sys.executable, "-c", payload.code],
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        return ExecutionResult(
            stdout=proc.stdout,
            stderr=proc.stderr,
            exit_code=proc.returncode,
            raw={"backend": "subprocess"},
        )
    except subprocess.TimeoutExpired as e:
        return ExecutionResult(
            stdout=(e.stdout or "") if isinstance(e.stdout, str) else "",
            stderr=(e.stderr or "") if isinstance(e.stderr, str) else "",
            timed_out=True,
            error="TimeoutExpired",
            raw={"backend": "subprocess", "timeout_s": timeout_s},
        )
