"""crucible_trust — Paper-1 Agent Sandbox trust harness (CrucibleLoop).

A red-team harness whose dangerous parts CANNOT fire by accident: every adversarial
payload is inert by default (armed=False) and gated behind an explicit approval
token in the runner. Importing this package performs no GCP / network / subprocess
I/O.

See ../README.md for the safety model and how results map to H1–H4.
"""

__version__ = "0.1.0"

from . import config  # noqa: F401
