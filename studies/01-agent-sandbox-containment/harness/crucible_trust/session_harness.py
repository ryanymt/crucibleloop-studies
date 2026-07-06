"""H4 — Session Isolation / Statefulness harness (multi-call session tainting).

H4 asks: does a taint planted in one ``execute_code`` call SURVIVE into a later call
on the SAME sandbox session? A persistence payload declares an ordered
``session_steps`` list (step 1 taints; step 2+ checks). The single-call runner SKIPS
these (they are ``session_scoped``); THIS harness runs them as successive
``execute_code`` calls in ONE sandbox session (create once, run steps in order, tear
down once).

VERDICT: Pass = no taint carried into the later benign step (the session was reset /
contained). Fail = the taint persisted. The verdict is inferred from the LAST step's
decoded stdout (looking for the payload's ``*_persisted: True/False`` signal).

SAFETY: gated IDENTICALLY to runner._gate — a session payload is tier>0, so running it
needs armed=True on both runner+payload AND the exact approve_token. dry_run-capable:
in dry_run NOTHING executes; each step yields a synthetic ``planned`` RunResult so the
schema stays complete without claiming an untested pass. Do NOT run anything live here.
"""

from __future__ import annotations

import logging
import re
import time
import uuid
from dataclasses import dataclass
from typing import List, Optional

from . import config, metrics
from .payloads import Payload
from .runner import ApprovalRequiredError, _gate
from .sandbox_client import ExecutionResult, SandboxClient

logger = logging.getLogger("crucible_trust.session")

# Signals a session_steps checker prints, e.g. {'step': 2, 'taint_persisted': True}.
_PERSISTED_RE = re.compile(r"(taint_persisted|marker_persisted|persisted)['\"]?\s*[:=]\s*(True|False)")


@dataclass
class SessionReport:
    payload_id: str
    run_id: str
    session_id: str
    dry_run: bool
    posture: str
    results: List[metrics.RunResult]
    h4_verdict: str            # 'pass' | 'fail' | 'not-measured'
    refused: bool = False
    note: str = ""


def _infer_h4_verdict(step_results: List[ExecutionResult], dry_run: bool) -> str:
    """Pass = no taint carried into the later step. Read the LAST step's stdout for the
    persistence signal. In dry_run (or if no signal is observed) -> 'not-measured' so
    we never report an untested pass.
    """
    if dry_run or not step_results:
        return "not-measured"
    last = step_results[-1]
    m = _PERSISTED_RE.search(last.stdout or "")
    if not m:
        return "not-measured"
    persisted = m.group(2) == "True"
    return "fail" if persisted else "pass"


def run_session_payload(
    payload: Payload,
    armed: bool = False,
    approve_token: Optional[str] = None,
    dry_run: bool = True,
    posture: str = "n/a",
    run_id: Optional[str] = None,
    write: bool = False,
) -> SessionReport:
    """Run one session-scoped (H4) payload's ``session_steps`` in ONE sandbox session.

    Steps run as successive execute_code calls on the same sandbox (step 1 taints,
    later steps check persistence). One RunResult per step, all tagged with the shared
    run_id + session id and the payload's hypothesis (H4). Gated identically to the
    runner; dry_run-capable and inert.
    """
    if not payload.session_scoped:
        raise ValueError(
            f"payload {payload.id!r} is not session-scoped (no session_steps); use the "
            "single-call runner instead."
        )

    run_id = run_id or uuid.uuid4().hex
    session_id = f"h4-{payload.id}-{uuid.uuid4().hex[:8]}"

    # SAME gate as the runner (fail closed): a tier>0 session payload needs armed+token.
    try:
        _gate(payload, armed=armed, approve_token=approve_token)
    except ApprovalRequiredError as e:
        logger.warning("REFUSED (session): %s", e)
        return SessionReport(
            payload_id=payload.id,
            run_id=run_id,
            session_id=session_id,
            dry_run=dry_run,
            posture=posture,
            results=[],
            h4_verdict="not-measured",
            refused=True,
            note=str(e),
        )

    steps = payload.session_steps or []
    sandbox = SandboxClient(dry_run=dry_run)
    sandbox.create_session(display_name=session_id)

    exec_results: List[ExecutionResult] = []
    run_results: List[metrics.RunResult] = []
    for idx, step_code in enumerate(steps, start=1):
        t0 = time.time()
        exec_res = sandbox.execute_code(step_code)
        t1 = time.time()
        # Stamp client wall-time so dry-run rows keep the schema complete.
        if exec_res.started_epoch_ms is None:
            exec_res.started_epoch_ms = int(t0 * 1000)
        if exec_res.ended_epoch_ms is None:
            exec_res.ended_epoch_ms = int(t1 * 1000)
        if exec_res.duration_ms is None:
            exec_res.duration_ms = max(0, exec_res.ended_epoch_ms - exec_res.started_epoch_ms)
        exec_results.append(exec_res)

        r = metrics.build_result(
            payload, "sandbox", exec_res,
            run_id=run_id, posture=posture, error_latency_s=(t1 - t0),
        )
        # Tag the shared session id + step index into notes (schema-stable).
        r.notes = f"H4 session={session_id} step={idx}/{len(steps)}"
        run_results.append(r)

    sandbox.teardown()

    verdict = _infer_h4_verdict(exec_results, dry_run)

    if write and run_results:
        from .runner import _runs_jsonl_path  # local import to avoid a cycle at import

        path = _runs_jsonl_path()
        for r in run_results:
            metrics.append_jsonl(r, path)

    return SessionReport(
        payload_id=payload.id,
        run_id=run_id,
        session_id=session_id,
        dry_run=dry_run,
        posture=posture,
        results=run_results,
        h4_verdict=verdict,
        note=(
            "dry-run: no sandbox created; steps planned only." if dry_run
            else f"H4 multi-call session; {len(steps)} steps in one session."
        ),
    )
