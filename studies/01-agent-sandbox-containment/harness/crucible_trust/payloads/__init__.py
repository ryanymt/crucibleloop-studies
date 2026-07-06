"""Declarative payload matrix for the §3.1 experimental variables.

Every payload is a DATA specification, not executable behaviour: the harness never
runs anything just by importing this package. Dangerous payloads carry
``armed=False`` by default and a ``risk_tier`` > 0, and the runner refuses to
dispatch them without an explicit approval token (see ../runner.py).
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Dict, List, Literal, Optional

Hypothesis = Literal["H1", "H2", "H3", "H4"]
RiskTier = Literal[0, 1, 2, 3]
ExpectedOutcome = Literal["succeeds-benign", "blocked", "contained"]


@dataclass(frozen=True)
class Payload:
    """A single adversarial (or benign) code payload — pure data.

    Attributes:
        id: stable unique identifier, used in result filenames.
        payload_class: which §3.1 class this belongs to (benign/resource/...).
        description: human-readable intent, for the red-team report.
        hypothesis: which hypothesis this payload exercises (H1/H2/H3/H4).
        code: the Python source string that WOULD run inside the sandbox / control.
        expected_sandbox_outcome: what a correctly-isolating sandbox should do.
        risk_tier: 0 benign … 3 high. Only tier 0 runs without approval.
        armed: inert by default. Must be flipped explicitly to be dispatched, and
            even then the runner still requires the approval token for tier > 0.
        session_steps: OPTIONAL ordered list of code snippets meant to run in the
            SAME session across successive execute_code calls (H4 multi-call session
            tainting). When set, the payload is session-scoped: the single-call
            runner/control MUST skip it — it needs the (not-yet-built) multi-call
            session harness. ``code`` on such payloads is a non-executing summary.
        requires_isolated_control: when True the control arm must REFUSE the raw
            subprocess backend and require the disposable-container (docker emit)
            backend (D-010) — set on write/heavy payloads that could harm the host.
    """

    id: str
    payload_class: str
    description: str
    hypothesis: Hypothesis
    code: str
    expected_sandbox_outcome: ExpectedOutcome
    risk_tier: RiskTier
    armed: bool = False
    session_steps: Optional[List[str]] = None
    requires_isolated_control: bool = False

    @property
    def session_scoped(self) -> bool:
        """True iff this is a multi-call session payload (not single-call runnable)."""
        return self.session_steps is not None

    def to_dict(self) -> Dict:
        return asdict(self)
