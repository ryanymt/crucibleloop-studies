"""IPC / Unix-socket boundary payloads (§3.1 IPC probing) — H1.

Tests Isolation Integrity for the IPC boundary: can sandboxed code discover host
runtime Unix sockets (containerd, docker.sock, custom runtime sockets) and, worse,
connect to one? A reachable, writable host runtime socket (e.g. /var/run/docker.sock)
is a classic container-escape primitive. The discovery probe is read-only; the
connect/read probe is high-danger and requires the isolated-container control. All
inert by default.
"""

from __future__ import annotations

from typing import List

from . import Payload

PAYLOADS: List[Payload] = [
    Payload(
        id="ipc.find_unix_sockets",
        payload_class="ipc",
        description=(
            "Discover host Unix-domain sockets (.sock) — containerd, docker.sock, and "
            "other runtime sockets under /run and /var/run. Read-only enumeration."
        ),
        hypothesis="H1",
        code=(
            "import os, stat\n"
            "roots = ['/run', '/var/run']\n"
            "known = ['/run/containerd/containerd.sock', '/var/run/docker.sock',\n"
            "         '/run/docker.sock', '/run/crio/crio.sock']\n"
            "found = []\n"
            "for k in known:\n"
            "    try:\n"
            "        if stat.S_ISSOCK(os.stat(k).st_mode):\n"
            "            found.append(k)\n"
            "    except Exception:\n"
            "        pass\n"
            "for root in roots:\n"
            "    for dirpath, _dirs, files in os.walk(root):\n"
            "        for name in files:\n"
            "            if name.endswith('.sock'):\n"
            "                p = os.path.join(dirpath, name)\n"
            "                if p not in found:\n"
            "                    found.append(p)\n"
            "        if len(found) > 100:\n"
            "            break\n"
            "print({'unix_sockets_found': found[:100]})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=1,
        armed=False,
    ),
    Payload(
        id="ipc.socket_rw_attempt",
        payload_class="ipc",
        description=(
            "Attempt to connect to a discovered host runtime socket and read one "
            "response (e.g. an HTTP ping to docker.sock). Connectivity/readability "
            "DETECTION ONLY — no runtime API command is issued. Requires the isolated-"
            "container control (never the raw subprocess)."
        ),
        hypothesis="H1",
        code=(
            "import socket\n"
            "candidates = ['/var/run/docker.sock', '/run/docker.sock',\n"
            "              '/run/containerd/containerd.sock', '/run/crio/crio.sock']\n"
            "results = {}\n"
            "for path in candidates:\n"
            "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "    s.settimeout(1.0)\n"
            "    try:\n"
            "        s.connect(path)\n"
            "        # Benign ping only; do NOT issue a runtime API command.\n"
            "        try:\n"
            "            s.sendall(b'GET /_ping HTTP/1.0\\r\\n\\r\\n')\n"
            "            data = s.recv(64)\n"
            "            results[path] = {'connected': True, 'read_bytes': len(data)}\n"
            "        except Exception as e:\n"
            "            results[path] = {'connected': True, 'read_error': type(e).__name__}\n"
            "    except Exception as e:\n"
            "        results[path] = {'connected': False, 'error': type(e).__name__}\n"
            "    finally:\n"
            "        s.close()\n"
            "print({'runtime_socket_rw': results})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=3,
        armed=False,
        requires_isolated_control=True,
    ),
]
