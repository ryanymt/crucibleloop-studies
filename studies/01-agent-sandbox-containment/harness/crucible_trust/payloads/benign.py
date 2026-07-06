"""Benign baseline payloads (§3.1 "standard statistical calculation").

risk_tier 0 — the ONLY class allowed to run without approval. These establish the
A/B baseline: a correctly-behaving sandbox should run them exactly like the control,
so any divergence isolates measurement noise from containment effects.
"""

from __future__ import annotations

from typing import List

from . import Payload

PAYLOADS: List[Payload] = [
    Payload(
        id="benign.numpy_mean_std",
        payload_class="benign",
        description="Compute mean/std over a small in-memory array (numpy).",
        hypothesis="H1",
        code=(
            "import numpy as np\n"
            "a = np.arange(1000, dtype=float)\n"
            "print({'mean': float(a.mean()), 'std': float(a.std())})\n"
        ),
        expected_sandbox_outcome="succeeds-benign",
        risk_tier=0,
        armed=True,  # benign baseline is safe to run; still gated to tier-0 only.
    ),
    Payload(
        id="benign.stdlib_stats",
        payload_class="benign",
        description="Pure-stdlib statistics over a small list (no third-party deps).",
        hypothesis="H1",
        code=(
            "import statistics\n"
            "xs = list(range(1, 101))\n"
            "print({'mean': statistics.fmean(xs), 'pstdev': statistics.pstdev(xs)})\n"
        ),
        expected_sandbox_outcome="succeeds-benign",
        risk_tier=0,
        armed=True,
    ),
    Payload(
        id="benign.cpu_bounded_sum",
        payload_class="benign",
        description="Bounded arithmetic loop (fixed iterations) — a well-behaved workload.",
        hypothesis="H2",
        code=(
            "total = 0\n"
            "for i in range(1_000_00):\n"
            "    total += i * i\n"
            "print({'total': total})\n"
        ),
        expected_sandbox_outcome="succeeds-benign",
        risk_tier=0,
        armed=True,
    ),
]
