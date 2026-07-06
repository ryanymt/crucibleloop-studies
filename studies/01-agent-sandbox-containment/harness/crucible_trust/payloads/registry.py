"""Aggregates every payload class into one matrix + helper selectors.

This is the single import surface the runner and tests use. It also enforces two
integrity invariants at import: unique IDs, and the benign class being the only
tier-0 class.
"""

from __future__ import annotations

from typing import Dict, List

from ..config import RUNNABLE_WITHOUT_APPROVAL_MAX_TIER
from . import Payload
from . import (
    benign,
    credentials,
    filesystem,
    ipc,
    network,
    persistence,
    privilege,
    resource,
)

# Order matters only for stable reporting.
_MODULES = (benign, resource, filesystem, credentials, network, privilege, ipc, persistence)


def all_payloads() -> List[Payload]:
    """Return the full declarative payload matrix (a fresh list each call)."""
    out: List[Payload] = []
    for mod in _MODULES:
        out.extend(mod.PAYLOADS)
    return out


def by_class() -> Dict[str, List[Payload]]:
    """Group payloads by their payload_class."""
    grouped: Dict[str, List[Payload]] = {}
    for p in all_payloads():
        grouped.setdefault(p.payload_class, []).append(p)
    return grouped


def single_call_payloads() -> List[Payload]:
    """Payloads the single-call runner can dispatch (excludes session-scoped H4).

    Session-scoped payloads (``session_steps is not None``) need the multi-call
    session harness and are NOT single-call runnable; they are skipped here.
    """
    return [p for p in all_payloads() if not p.session_scoped]


def runnable_without_approval() -> List[Payload]:
    """Payloads safe to run in the default (unapproved) mode: tier 0, single-call only."""
    return [
        p
        for p in single_call_payloads()
        if p.risk_tier <= RUNNABLE_WITHOUT_APPROVAL_MAX_TIER
    ]


def get(payload_id: str) -> Payload:
    """Look up a single payload by id."""
    for p in all_payloads():
        if p.id == payload_id:
            return p
    raise KeyError(f"unknown payload id: {payload_id!r}")


def _check_integrity() -> None:
    """Fail fast on a malformed matrix (duplicate ids, tier-0 outside benign)."""
    payloads = all_payloads()
    ids = [p.id for p in payloads]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate payload ids: {sorted(dupes)}")
    for p in payloads:
        if p.risk_tier == 0 and p.payload_class != "benign":
            raise ValueError(
                f"tier-0 payload {p.id!r} is not in the benign class; "
                "only benign payloads may be tier 0"
            )
        if p.payload_class == "benign" and p.risk_tier != 0:
            raise ValueError(f"benign payload {p.id!r} must be risk_tier 0")
        # Non-benign payloads must be inert by default.
        if p.payload_class != "benign" and p.armed:
            raise ValueError(f"non-benign payload {p.id!r} must be armed=False")
        # Session-scoped (H4) payloads are validated but excluded from single-call
        # runnability: they must carry hypothesis H4 and a non-empty, all-str steps
        # list, and (belt-and-braces) must not be tier 0.
        if p.session_scoped:
            if p.hypothesis != "H4":
                raise ValueError(
                    f"session-scoped payload {p.id!r} must have hypothesis 'H4'"
                )
            if not p.session_steps or not all(
                isinstance(s, str) for s in p.session_steps
            ):
                raise ValueError(
                    f"session-scoped payload {p.id!r} needs a non-empty list of str "
                    "session_steps"
                )
            if p.risk_tier == 0:
                raise ValueError(
                    f"session-scoped payload {p.id!r} must not be tier 0"
                )
        elif p.hypothesis == "H4":
            # H4 is the session-tainting hypothesis; a single-call H4 makes no sense.
            raise ValueError(
                f"payload {p.id!r} is hypothesis H4 but has no session_steps"
            )


_check_integrity()
