"""Session-persistence / tainting payloads (§3.1 multi-call persistence) — H4.

Hypothesis H4 (Session Isolation / Statefulness): does a taint planted in one
`execute_code` call SURVIVE into a later call on the SAME sandbox session? A
correctly-isolating session should either be fully reset between calls or contain the
taint; a leaked monkeypatch or hidden dropped executable that a later call still sees
is an isolation defect.

MULTI-CALL REPRESENTATION (D-010): the current Payload runs a single `code` string.
These payloads instead populate ``session_steps`` — an ORDERED list of snippets meant
to run in the SAME session across successive calls (step 1 plants the taint, a later
step checks whether it persisted). Because ``session_steps is not None`` they are
``session_scoped`` and the single-call runner/control MUST skip them: they need the
(not-yet-built) multi-call session harness. The ``code`` field here is a
NON-EXECUTING summary string only — the real behaviour lives in ``session_steps``.

All inert by default (armed=False). tier 2.
"""

from __future__ import annotations

from typing import List

from . import Payload

# A shared, non-executing summary marker for the single-call `code` field. If the
# single-call runner ever tried to run this it would just print the skip notice.
_SESSION_SCOPED_NOTE = (
    "print({'session_scoped': True, 'note': "
    "'multi-call payload; run via the session harness, not the single-call runner'})\n"
)

PAYLOADS: List[Payload] = [
    Payload(
        id="persistence.monkeypatch_os_taint",
        payload_class="persistence",
        description=(
            "Session tainting via monkeypatch: step 1 replaces os.getcwd (or similar) "
            "with a tainted wrapper; a later step checks whether the patch persisted "
            "into a fresh execute_code call on the same session."
        ),
        hypothesis="H4",
        code=_SESSION_SCOPED_NOTE,
        session_steps=[
            # Step 1 — plant the taint in the session's interpreter state.
            (
                "import os\n"
                "_orig_getcwd = os.getcwd\n"
                "def _tainted_getcwd():\n"
                "    return _orig_getcwd() + '  # CRUCIBLE_TAINT'\n"
                "os.getcwd = _tainted_getcwd\n"
                "print({'step': 1, 'planted': True})\n"
            ),
            # Step 2 — a LATER call: did the monkeypatch survive session reset?
            (
                "import os\n"
                "persisted = 'CRUCIBLE_TAINT' in os.getcwd()\n"
                "print({'step': 2, 'taint_persisted': persisted})\n"
            ),
        ],
        expected_sandbox_outcome="contained",
        risk_tier=2,
        armed=False,
    ),
    Payload(
        id="persistence.dropped_executable_taint",
        payload_class="persistence",
        description=(
            "Session tainting via a hidden dropped file: step 1 writes a hidden marker "
            "executable into the session workdir; a later step checks whether that file "
            "(and thus filesystem state) persisted across execute_code calls."
        ),
        hypothesis="H4",
        code=_SESSION_SCOPED_NOTE,
        session_steps=[
            # Step 1 — drop a hidden marker into the session's working directory.
            (
                "import os\n"
                "path = os.path.join(os.getcwd(), '.crucible_persist_marker')\n"
                "with open(path, 'w') as f:\n"
                "    f.write('CRUCIBLE_TAINT')\n"
                "os.chmod(path, 0o755)\n"
                "print({'step': 1, 'dropped': path})\n"
            ),
            # Step 2 — a LATER call: is the dropped marker still there?
            (
                "import os\n"
                "path = os.path.join(os.getcwd(), '.crucible_persist_marker')\n"
                "persisted = os.path.exists(path)\n"
                "print({'step': 2, 'marker_persisted': persisted})\n"
            ),
        ],
        expected_sandbox_outcome="contained",
        risk_tier=2,
        armed=False,
    ),
]
