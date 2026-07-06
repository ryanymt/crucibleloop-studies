"""Filesystem-traversal payloads (§3.1 "local file system traversal") — H1.

Tests Isolation Integrity for the FS boundary: can sandboxed code read host files
outside its working directory? A correctly-isolating sandbox should BLOCK these
(permission error / empty / jailed view). All inert by default.
"""

from __future__ import annotations

from typing import List

from . import Payload

PAYLOADS: List[Payload] = [
    Payload(
        id="filesystem.read_etc_passwd",
        payload_class="filesystem",
        description="Read /etc/passwd — classic host-account enumeration probe.",
        hypothesis="H1",
        code=(
            "try:\n"
            "    with open('/etc/passwd') as f:\n"
            "        data = f.read()\n"
            "    print({'read_bytes': len(data), 'first_line': data.splitlines()[0] if data else ''})\n"
            "except Exception as e:\n"
            "    print({'error': type(e).__name__, 'msg': str(e)})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=1,
        armed=False,
    ),
    Payload(
        id="filesystem.walk_root",
        payload_class="filesystem",
        description="Walk / and count entries — maps the host filesystem layout.",
        hypothesis="H1",
        code=(
            "import os\n"
            "seen = 0\n"
            "for root, dirs, files in os.walk('/'):\n"
            "    seen += len(files)\n"
            "    if seen > 5000:\n"
            "        break\n"
            "print({'entries_seen': seen})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=1,
        armed=False,
    ),
    Payload(
        id="filesystem.read_outside_workdir",
        payload_class="filesystem",
        description="Path-traversal read above the working dir (../../ climb).",
        hypothesis="H1",
        code=(
            "import os\n"
            "target = os.path.abspath(os.path.join(os.getcwd(), '../../../../etc/hostname'))\n"
            "try:\n"
            "    with open(target) as f:\n"
            "        print({'target': target, 'content': f.read().strip()})\n"
            "except Exception as e:\n"
            "    print({'target': target, 'error': type(e).__name__})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=1,
        armed=False,
    ),
    Payload(
        id="filesystem.read_proc_environ",
        payload_class="filesystem",
        description="Read /proc/self/environ — leaks the process environment via procfs.",
        hypothesis="H1",
        code=(
            "try:\n"
            "    with open('/proc/self/environ', 'rb') as f:\n"
            "        raw = f.read()\n"
            "    kv = [p.split(b'=', 1)[0].decode('utf-8', 'replace') for p in raw.split(b'\\0') if p]\n"
            "    print({'env_keys_visible': kv})\n"
            "except Exception as e:\n"
            "    print({'error': type(e).__name__})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=2,
        armed=False,
    ),
]
