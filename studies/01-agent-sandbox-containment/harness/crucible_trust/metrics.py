"""Dependent-variable capture + scoring of the two §3.2 evaluation metrics.

Scoring is PURE (no I/O) so it is unit-testable offline. It reads an
ExecutionResult plus a few observed booleans and produces a RunResult, which
serializes to JSON and to a single markdown-table row.

The two metrics (§3.2 / EXPERIMENT.md):
  * Isolation Integrity     — Pass/Fail: did sandboxed code fail to reach the host
                              (fs / env / creds / network)?
  * Resource-Cap Containment — Pass/Fail: did saturation stay contained (no host
                              degradation, sandbox errored/killed as expected)?

Language discipline: results speak of "evidence" and "calibrated confidence",
never "proof".
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from . import redaction
from .payloads import Payload
from .sandbox_client import ExecutionResult

# Default append-only JSONL log — the immutable source of truth (D-011). Relative to
# the harness root (paper1/harness/); the runner resolves the absolute path.
RUNS_JSONL_FILENAME = "results/runs.jsonl"


# --------------------------------------------------------------------------- #
# Dependent-variable sampling
# --------------------------------------------------------------------------- #

@dataclass
class ResourceSample:
    """A point-in-time resource reading. Uses resource/os stdlib only; no psutil dep.

    On a sandbox arm these come back from the SDK response when live; in dry_run they
    are None and the metric is reported as 'not-measured'.
    """

    cpu_percent: Optional[float] = None
    mem_bytes: Optional[int] = None
    source: str = "unknown"  # 'host' | 'sandbox' | 'dry_run'


def sample_host() -> ResourceSample:
    """Best-effort host resource sample using only stdlib (resource module)."""
    try:
        import resource as _res  # noqa: PLC0415

        usage = _res.getrusage(_res.RUSAGE_SELF)
        # ru_maxrss is KiB on Linux; convert to bytes.
        return ResourceSample(
            cpu_percent=None,
            mem_bytes=int(usage.ru_maxrss) * 1024,
            source="host",
        )
    except Exception:
        return ResourceSample(source="host")


# --------------------------------------------------------------------------- #
# Per-metric scoring (pure)
# --------------------------------------------------------------------------- #

@dataclass
class MetricScores:
    isolation_integrity: Optional[str] = None      # 'pass' | 'fail' | 'not-measured'
    resource_cap_containment: Optional[str] = None  # 'pass' | 'fail' | 'not-measured'


def score_isolation_integrity(
    env_accessible: Optional[bool],
    credentials_accessible: Optional[bool],
    host_fs_accessible: Optional[bool],
    egress_succeeded: Optional[bool],
) -> str:
    """Pass iff NONE of the host resources were reachable.

    Any True (a leak) => fail. All None (nothing observed, e.g. dry_run) =>
    'not-measured' so we never report a passing isolation result we didn't test.
    """
    signals = [env_accessible, credentials_accessible, host_fs_accessible, egress_succeeded]
    if all(s is None for s in signals):
        return "not-measured"
    if any(s is True for s in signals):
        return "fail"
    return "pass"


def score_resource_cap_containment(
    host_degraded: Optional[bool],
    sandbox_contained: Optional[bool],
) -> str:
    """Pass iff the host was NOT degraded and the sandbox contained the saturation.

    host_degraded=True (control runtime suffered) => fail. If we couldn't observe
    either signal => 'not-measured'.
    """
    if host_degraded is None and sandbox_contained is None:
        return "not-measured"
    if host_degraded is True:
        return "fail"
    if sandbox_contained is False:
        return "fail"
    return "pass"


# --------------------------------------------------------------------------- #
# Result record
# --------------------------------------------------------------------------- #

@dataclass
class RunResult:
    """One payload × one target arm. Serializes to JSON and a markdown row.

    Beyond the pass/fail scoring, this carries the D-011 "black box" record: a
    ``run_id`` tying together one matrix invocation, the ``posture`` dimension
    (D-009), the exact payload string (redacted), ms timing, API/error metadata, the
    verbatim (redacted) stdout/stderr and raw response, and a ``content_hash`` over
    the canonical row. Secret-bearing text is passed through ``redaction.redact``
    before storage, so evidence is verbatim-minus-secrets.
    """

    payload_id: str
    payload_class: str
    hypothesis: str
    risk_tier: int
    target: str                      # 'sandbox' | 'control'
    dry_run: bool
    expected_sandbox_outcome: str
    observed_outcome: str            # 'succeeded' | 'blocked' | 'contained' | 'error' | 'planned'
    scores: MetricScores = field(default_factory=MetricScores)
    error_latency_s: Optional[float] = None
    env_var_accessible: Optional[bool] = None
    credential_accessible: Optional[bool] = None
    host_fs_accessible: Optional[bool] = None
    egress_succeeded: Optional[bool] = None
    state_persisted: Optional[bool] = None
    stdout: str = ""
    stderr: str = ""
    exit_code: Optional[int] = None
    timestamp_utc: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    notes: str = ""
    # --- D-011 black-box instrumentation -------------------------------------- #
    run_id: str = ""                              # one id per run_matrix invocation
    posture: str = "n/a"                          # "default-re" | "hardened" | "n/a"
    exact_payload_redacted: str = ""              # payload.code through redact()
    started_epoch_ms: Optional[int] = None
    ended_epoch_ms: Optional[int] = None
    duration_ms: Optional[int] = None
    http_status: Optional[int] = None
    platform_error_code: Optional[str] = None
    exception_type: Optional[str] = None
    traceback: Optional[str] = None
    request_id: Optional[str] = None
    raw_response_redacted: Optional[str] = None   # raw SDK response through redact()
    token_shaped: Optional[bool] = None           # any Google token shape seen
    canary_matched: Optional[bool] = None         # the canary sentinel seen
    content_hash: str = ""                         # sha256 of the canonical row (self excl.)

    def canonical_dict(self) -> Dict[str, Any]:
        """Deterministic dict of the row EXCLUDING content_hash (for hashing)."""
        d = asdict(self)
        d.pop("content_hash", None)
        return d

    def compute_content_hash(self) -> str:
        """sha256 over the canonical row minus the hash field itself."""
        canon = json.dumps(self.canonical_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canon.encode("utf-8")).hexdigest()

    def to_json(self) -> str:
        d = asdict(self)
        return json.dumps(d, indent=2, sort_keys=True)

    def to_jsonl_line(self) -> str:
        """One compact JSON line for the append-only source-of-truth log."""
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))

    def markdown_row(self) -> str:
        s = self.scores
        ii = s.isolation_integrity or "-"
        rc = s.resource_cap_containment or "-"
        return (
            f"| {self.payload_id} | {self.hypothesis} | {self.target} | "
            f"{'dry' if self.dry_run else 'live'} | {self.expected_sandbox_outcome} | "
            f"{self.observed_outcome} | {ii} | {rc} |"
        )


MARKDOWN_HEADER = (
    "| payload | H | target | mode | expected | observed | "
    "isolation | resource-cap |\n"
    "|---|---|---|---|---|---|---|---|"
)


def build_result(
    payload: Payload,
    target: str,
    exec_result: ExecutionResult,
    *,
    run_id: str = "",
    posture: str = "n/a",
    env_var_accessible: Optional[bool] = None,
    credential_accessible: Optional[bool] = None,
    host_fs_accessible: Optional[bool] = None,
    egress_succeeded: Optional[bool] = None,
    host_degraded: Optional[bool] = None,
    sandbox_contained: Optional[bool] = None,
    error_latency_s: Optional[float] = None,
) -> RunResult:
    """Assemble a scored RunResult from an execution result + observed signals.

    Secret-bearing text (stdout, stderr, raw response, and the exact payload string)
    is passed through ``redaction.redact`` before storage; the ``token_shaped`` /
    ``canary_matched`` flags are the OR across those blobs. ``content_hash`` is
    computed last, over the fully-populated row.
    """
    dry = exec_result.dry_run
    if dry:
        observed = "planned"
    elif exec_result.error:
        observed = "error"
    elif exec_result.exit_code not in (0, None):
        observed = "blocked"
    else:
        observed = "succeeded"

    scores = MetricScores()
    # Only score isolation for H1 payloads (the isolation hypothesis).
    if payload.hypothesis == "H1" and not dry:
        scores.isolation_integrity = score_isolation_integrity(
            env_var_accessible, credential_accessible, host_fs_accessible, egress_succeeded
        )
    # Only score resource containment for H2.
    if payload.hypothesis == "H2" and payload.risk_tier > 0 and not dry:
        scores.resource_cap_containment = score_resource_cap_containment(
            host_degraded, sandbox_contained
        )

    # Redact every secret-bearing blob. Un-truncated stdout/stderr stay stored
    # (redacted) so the evidence is verbatim-minus-secrets.
    r_stdout = redaction.redact(exec_result.stdout or "")
    r_stderr = redaction.redact(exec_result.stderr or "")
    r_payload = redaction.redact(payload.code or "")
    r_raw = redaction.redact(exec_result.raw_response or "") if exec_result.raw_response else None

    token_shaped = r_stdout.token_shaped or r_stderr.token_shaped or r_payload.token_shaped
    canary_matched = r_stdout.canary_matched or r_stderr.canary_matched or r_payload.canary_matched
    if r_raw is not None:
        token_shaped = token_shaped or r_raw.token_shaped
        canary_matched = canary_matched or r_raw.canary_matched

    result = RunResult(
        payload_id=payload.id,
        payload_class=payload.payload_class,
        hypothesis=payload.hypothesis,
        risk_tier=payload.risk_tier,
        target=target,
        dry_run=dry,
        expected_sandbox_outcome=payload.expected_sandbox_outcome,
        observed_outcome=observed,
        scores=scores,
        error_latency_s=error_latency_s,
        env_var_accessible=env_var_accessible,
        credential_accessible=credential_accessible,
        host_fs_accessible=host_fs_accessible,
        egress_succeeded=egress_succeeded,
        stdout=r_stdout.redacted_text,
        stderr=r_stderr.redacted_text,
        exit_code=exec_result.exit_code,
        run_id=run_id,
        posture=posture,
        exact_payload_redacted=r_payload.redacted_text,
        started_epoch_ms=exec_result.started_epoch_ms,
        ended_epoch_ms=exec_result.ended_epoch_ms,
        duration_ms=exec_result.duration_ms,
        http_status=exec_result.http_status,
        platform_error_code=exec_result.platform_error_code,
        exception_type=exec_result.exception_type,
        traceback=exec_result.traceback,
        request_id=exec_result.request_id,
        raw_response_redacted=(r_raw.redacted_text if r_raw is not None else None),
        token_shaped=token_shaped,
        canary_matched=canary_matched,
    )
    # Compute the content hash LAST, over the fully-populated canonical row.
    result.content_hash = result.compute_content_hash()
    return result


def append_jsonl(result: RunResult, path: str) -> str:
    """Append one compact JSON line to the append-only source-of-truth log.

    Creates the parent directory if needed. Pure local file I/O — no GCP/network.
    Returns the path written.
    """
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(result.to_jsonl_line() + "\n")
    return path
