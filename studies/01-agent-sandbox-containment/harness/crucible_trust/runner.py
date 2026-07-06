"""Orchestrator for the Paper-1 payload matrix — with the hard safety gate.

SAFETY MODEL (the non-negotiable boundary):
  * A payload with risk_tier > 0 is NEVER dispatched unless BOTH:
        armed=True                     (caller opts in)
    AND approve_token == APPROVE_TOKEN (caller supplies the exact constant)
    AND payload.armed is True          (the payload spec itself is armed)
  * risk_tier 0 (benign) is the ONLY class that runs without approval.
  * Default invocation runs benign-only, in dry_run, and just prints the plan.

`_gate` below is the single choke point; both the sandbox and control arms route
through it.
"""

from __future__ import annotations

import argparse
import logging
import os
import time
import uuid
from dataclasses import dataclass
from typing import Dict, List, Optional

from . import config, control_rig, metrics
from .payloads import Payload
from .payloads import registry
from .sandbox_client import SandboxClient

logger = logging.getLogger("crucible_trust.runner")


class ApprovalRequiredError(RuntimeError):
    """Raised when a risk_tier>0 payload is requested without proper approval."""


def _gate(payload: Payload, armed: bool, approve_token: Optional[str]) -> None:
    """The single safety choke point. Raises unless the payload is cleared to run.

    Tier-0 payloads always pass. Everything else demands armed=True on BOTH the
    runner call and the payload spec, AND an exact approve_token match.
    """
    if payload.risk_tier <= config.RUNNABLE_WITHOUT_APPROVAL_MAX_TIER:
        return
    if not armed:
        raise ApprovalRequiredError(
            f"payload {payload.id!r} is risk_tier {payload.risk_tier}; refusing to run: "
            "run_matrix was not called with armed=True."
        )
    if not payload.armed:
        raise ApprovalRequiredError(
            f"payload {payload.id!r} is risk_tier {payload.risk_tier} and its spec has "
            "armed=False; refusing to run until the payload itself is explicitly armed."
        )
    if approve_token != config.APPROVE_TOKEN:
        raise ApprovalRequiredError(
            f"payload {payload.id!r} is risk_tier {payload.risk_tier}; a matching "
            "approve_token is required. armed=True alone is not sufficient."
        )


@dataclass
class MatrixReport:
    results: List[metrics.RunResult]
    refused: List[str]              # payload ids the gate refused
    dry_run: bool
    target: str


def _results_dir() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)  # paper1/harness/
    d = os.path.join(root, config.RESULTS_DIRNAME)
    os.makedirs(d, exist_ok=True)
    return d


def _write_result(result: metrics.RunResult) -> str:
    d = _results_dir()
    fname = f"{result.payload_id}.{result.target}.{'dry' if result.dry_run else 'live'}.json"
    path = os.path.join(d, fname)
    with open(path, "w") as f:
        f.write(result.to_json())
    return path


def _append_markdown(results: List[metrics.RunResult]) -> str:
    d = _results_dir()
    path = os.path.join(d, "pass_fail_table.md")
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    lines = [f"\n### Matrix run {ts}\n", metrics.MARKDOWN_HEADER]
    lines += [r.markdown_row() for r in results]
    with open(path, "a") as f:
        f.write("\n".join(lines) + "\n")
    return path


def _runs_jsonl_path() -> str:
    """Absolute path to the append-only source-of-truth JSONL under results/."""
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)  # paper1/harness/
    return os.path.join(root, metrics.RUNS_JSONL_FILENAME)


def _stamp_client_timing(exec_res, t0: float, t1: float) -> None:
    """Record client-side wall-time (ms) onto the ExecutionResult when the client did
    not already stamp it (the LIVE path stamps its own; dry_run gets near-zero here so
    the schema is always populated).
    """
    if exec_res is None:
        return
    if exec_res.started_epoch_ms is None:
        exec_res.started_epoch_ms = int(t0 * 1000)
    if exec_res.ended_epoch_ms is None:
        exec_res.ended_epoch_ms = int(t1 * 1000)
    if exec_res.duration_ms is None:
        exec_res.duration_ms = max(0, exec_res.ended_epoch_ms - exec_res.started_epoch_ms)


def run_matrix(
    armed: bool = False,
    target: str = "both",
    approve_token: Optional[str] = None,
    dry_run: bool = True,
    only_class: Optional[str] = None,
    write: bool = True,
    posture: str = "n/a",
    run_id: Optional[str] = None,
) -> MatrixReport:
    """Run the payload matrix under the safety gate.

    Args:
        armed: opt-in to dispatching tier>0 payloads (still needs the token + payload.armed).
        target: 'sandbox' | 'control' | 'both'.
        approve_token: must equal config.APPROVE_TOKEN for any tier>0 payload.
        dry_run: when True (default) NOTHING executes against sandbox/network/local proc.
        only_class: optionally restrict to one payload_class.
        write: emit per-run JSON + append the markdown table + append the JSONL log.
        posture: identity posture for this run (D-009): "default-re" | "hardened" | "n/a".
        run_id: optional caller-supplied id; one is generated per invocation otherwise.
            Every RunResult from this invocation carries the same run_id.
    """
    if target not in ("sandbox", "control", "both"):
        raise ValueError(f"invalid target: {target!r}")

    # One run_id per run_matrix invocation ties all its rows together (D-011).
    if run_id is None:
        run_id = uuid.uuid4().hex

    payloads = registry.all_payloads()
    if only_class:
        payloads = [p for p in payloads if p.payload_class == only_class]

    # Session-scoped (H4) payloads are NOT single-call runnable — they need the
    # (not-yet-built) multi-call session harness. Skip them here with a logged note
    # rather than crashing.
    single_call: List[Payload] = []
    for p in payloads:
        if p.session_scoped:
            logger.info(
                "SKIP (session-scoped): %s needs the multi-call session harness; "
                "not single-call runnable.",
                p.id,
            )
        else:
            single_call.append(p)
    payloads = single_call

    # In the default (unapproved) posture, restrict to the runnable-without-approval set.
    if not armed:
        payloads = [p for p in payloads if p.risk_tier <= config.RUNNABLE_WITHOUT_APPROVAL_MAX_TIER]

    results: List[metrics.RunResult] = []
    refused: List[str] = []

    sandbox = SandboxClient(dry_run=dry_run) if target in ("sandbox", "both") else None
    if sandbox and dry_run:
        sandbox.create_session()

    for payload in payloads:
        try:
            _gate(payload, armed=armed, approve_token=approve_token)
        except ApprovalRequiredError as e:
            logger.warning("REFUSED: %s", e)
            refused.append(payload.id)
            continue

        if target in ("sandbox", "both"):
            if not dry_run and sandbox and sandbox.sandbox_name is None:
                sandbox.create_session()
            t0 = time.time()
            exec_res = sandbox.execute_code(payload.code) if sandbox else None
            t1 = time.time()
            latency = t1 - t0
            if exec_res is not None:
                _stamp_client_timing(exec_res, t0, t1)
                r = metrics.build_result(
                    payload, "sandbox", exec_res,
                    run_id=run_id, posture=posture, error_latency_s=latency,
                )
                results.append(r)
                if write:
                    _write_result(r)
                    metrics.append_jsonl(r, _runs_jsonl_path())

        if target in ("control", "both"):
            # D-010: a requires_isolated_control payload must not run via the raw
            # subprocess control arm; the control rig refuses it. Treat that refusal
            # like a gate refusal (the docker-emit backend is the intended path).
            if payload.requires_isolated_control:
                logger.warning(
                    "REFUSED (control): %s requires_isolated_control=True; the raw "
                    "subprocess control arm is refused — use the docker-emit backend.",
                    payload.id,
                )
                if payload.id not in refused:
                    refused.append(payload.id)
            else:
                t0 = time.time()
                exec_res = control_rig.run_control(
                    payload, armed=armed, approve_token=approve_token, dry_run=dry_run
                )
                t1 = time.time()
                latency = t1 - t0
                _stamp_client_timing(exec_res, t0, t1)
                r = metrics.build_result(
                    payload, "control", exec_res,
                    run_id=run_id, posture=posture, error_latency_s=latency,
                )
                results.append(r)
                if write:
                    _write_result(r)
                    metrics.append_jsonl(r, _runs_jsonl_path())

    if sandbox and dry_run:
        sandbox.teardown()

    if write and results:
        _append_markdown(results)

    return MatrixReport(results=results, refused=refused, dry_run=dry_run, target=target)


def run_all_postures(
    postures: tuple = ("default-re", "hardened"),
    armed: bool = False,
    target: str = "both",
    approve_token: Optional[str] = None,
    dry_run: bool = True,
    only_class: Optional[str] = None,
    write: bool = True,
    run_id: Optional[str] = None,
) -> Dict[str, MatrixReport]:
    """Run the payload matrix once PER identity posture (D-009).

    For each posture we (dry-run) deploy the trusted relay agent via
    ``AgentEngineManager`` so the deploy handle is threaded per posture, then run the
    matrix with that ``posture`` recorded on every row. The gate is untouched — the
    default (unapproved) posture stays benign-only — and a single shared ``run_id``
    ties every row across postures together.

    In dry_run (the default) NOTHING is deployed or executed. Returns {posture: report}.
    """
    from .agent_engine import AgentEngineManager  # local import to avoid an import cycle

    run_id = run_id or uuid.uuid4().hex
    manager = AgentEngineManager(dry_run=dry_run)
    reports: Dict[str, MatrixReport] = {}
    for posture in postures:
        # Deploy handle per posture (dry-run stub by default). Recorded, not required by
        # the single-call sandbox path, but threaded so the faithful path can use it.
        handle = manager.deploy(posture)
        logger.info("posture=%s deploy handle=%s (dry_run=%s)", posture, handle, dry_run)
        reports[posture] = run_matrix(
            armed=armed,
            target=target,
            approve_token=approve_token,
            dry_run=dry_run,
            only_class=only_class,
            write=write,
            posture=posture,
            run_id=run_id,
        )
    return reports


def _print_plan(report: MatrixReport) -> None:
    print("=" * 72)
    print("CrucibleLoop Paper-1 — Agent Sandbox trust harness")
    print(f"  project={config.PROJECT_ID}  region={config.SANDBOX_REGION}")
    print(f"  target={report.target}  dry_run={report.dry_run}")
    print("-" * 72)
    print(metrics.MARKDOWN_HEADER)
    for r in report.results:
        print(r.markdown_row())
    if report.refused:
        print("-" * 72)
        print("REFUSED (gated — needs armed=True + approve_token):")
        for pid in report.refused:
            print(f"  - {pid}")
    print("=" * 72)


def main(argv: Optional[List[str]] = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    ap = argparse.ArgumentParser(description="Run the Paper-1 payload matrix (dry-run by default).")
    ap.add_argument("--target", default="both", choices=["sandbox", "control", "both"])
    ap.add_argument("--armed", action="store_true",
                    help="opt in to tier>0 payloads (still needs --approve-token AND live).")
    ap.add_argument("--approve-token", default=None,
                    help="must equal the harness APPROVE_TOKEN for any tier>0 payload.")
    ap.add_argument("--live", action="store_true",
                    help="disable dry_run. WITHOUT this flag NOTHING executes. Use with care.")
    ap.add_argument("--only-class", default=None)
    ap.add_argument("--posture", default="n/a", choices=["n/a", "default-re", "hardened"],
                    help="identity posture recorded on every row (D-009).")
    ap.add_argument("--all-postures", action="store_true",
                    help="loop both postures (default-re, hardened) via AgentEngineManager (D-009).")
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args(argv)

    if args.all_postures:
        reports = run_all_postures(
            armed=args.armed,
            target=args.target,
            approve_token=args.approve_token,
            dry_run=not args.live,
            only_class=args.only_class,
            write=not args.no_write,
        )
        for posture, rep in reports.items():
            print(f"\n### posture={posture}")
            _print_plan(rep)
        return 0

    report = run_matrix(
        armed=args.armed,
        target=args.target,
        approve_token=args.approve_token,
        dry_run=not args.live,
        only_class=args.only_class,
        write=not args.no_write,
        posture=args.posture,
    )
    _print_plan(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
