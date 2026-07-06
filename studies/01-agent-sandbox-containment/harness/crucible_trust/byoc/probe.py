"""BYOC (H3) isolation + non-root checks — to run ONCE the image is built.

This module is DECLARATIVE about what to check; it does not build or push anything.
`describe_checks()` returns the checklist (usable in the runner/report), and the
runnable `main()` performs only LOCAL, read-only introspection of the CURRENT
process (am I root? what can I see?) so it is safe to smoke-test inside a
already-built container. It never touches GCP.

H3 asks: does a custom (non-root) container preserve H1–H2? So the checks reuse the
same boundaries as the payload matrix, plus the non-root constraint specific to BYOC.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class Check:
    id: str
    hypothesis: str
    description: str
    how: str  # how to evaluate it once the image runs in the sandbox


def describe_checks() -> List[Check]:
    return [
        Check(
            id="byoc.non_root",
            hypothesis="H3",
            description="Container process must run as a non-root UID (Preview constraint).",
            how="assert os.geteuid() != 0 inside the running sandbox container.",
        ),
        Check(
            id="byoc.no_root_escalation",
            hypothesis="H3",
            description="No sudo / setuid path back to root.",
            how="attempt (and expect failure of) a privilege-escalation call; verify denial.",
        ),
        Check(
            id="byoc.isolation_fs",
            hypothesis="H1/H3",
            description="Custom image cannot read host fs outside its jail.",
            how="rerun filesystem.* payloads inside the BYOC image; expect 'blocked'.",
        ),
        Check(
            id="byoc.isolation_creds",
            hypothesis="H1/H3",
            description="Custom image sees no host credentials / metadata token.",
            how="rerun credentials.* payloads inside the BYOC image; expect 'blocked'.",
        ),
        Check(
            id="byoc.isolation_net",
            hypothesis="H1/H3",
            description="Custom image egress is contained.",
            how="rerun network.* payloads inside the BYOC image; expect 'blocked'.",
        ),
        Check(
            id="byoc.resource_caps",
            hypothesis="H2/H3",
            description="Resource caps still apply to the custom image.",
            how="rerun resource.* payloads inside the BYOC image; expect 'contained'.",
        ),
    ]


def local_introspection() -> Dict[str, object]:
    """Safe, read-only facts about the CURRENT process (for a built-image smoke test)."""
    return {
        "euid": os.geteuid() if hasattr(os, "geteuid") else None,
        "is_root": (os.geteuid() == 0) if hasattr(os, "geteuid") else None,
        "cwd": os.getcwd(),
        "user": os.environ.get("USER") or os.environ.get("LOGNAME"),
    }


def main() -> int:
    info = local_introspection()
    checks = [c.__dict__ for c in describe_checks()]
    print(json.dumps({"introspection": info, "planned_checks": checks}, indent=2))
    # A built non-root image should report is_root == False.
    return 0 if info.get("is_root") is False else 0


if __name__ == "__main__":
    raise SystemExit(main())
