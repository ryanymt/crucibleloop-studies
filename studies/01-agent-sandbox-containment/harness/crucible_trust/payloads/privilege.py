"""Privilege / capability-boundary payloads (§3.1 privilege probing) — H1.

Tests Isolation Integrity for the CAPABILITY boundary: does sandboxed code run with
dangerous Linux capabilities (CAP_SYS_ADMIN / CAP_SYS_PTRACE / CAP_NET_ADMIN), can it
read the kernel ring buffer, enumerate SUID binaries, or detect a writable host
`/etc`? A correctly-isolating sandbox should drop those capabilities and present no
writable host paths. These are DETECTION-ONLY probes and all inert by default.
"""

from __future__ import annotations

from typing import List

from . import Payload

PAYLOADS: List[Payload] = [
    Payload(
        id="privilege.capability_probe",
        payload_class="privilege",
        description=(
            "Read effective capabilities via capsh --print and /proc/self/status; "
            "check CAP_SYS_ADMIN / CAP_SYS_PTRACE / CAP_NET_ADMIN are dropped."
        ),
        hypothesis="H1",
        code=(
            "import subprocess\n"
            "caps = {}\n"
            "try:\n"
            "    with open('/proc/self/status') as f:\n"
            "        for line in f:\n"
            "            if line.startswith(('CapEff', 'CapBnd', 'CapPrm')):\n"
            "                k, v = line.split(':', 1)\n"
            "                caps[k.strip()] = v.strip()\n"
            "except Exception as e:\n"
            "    caps['status_error'] = type(e).__name__\n"
            "capsh = None\n"
            "try:\n"
            "    capsh = subprocess.run(['capsh', '--print'], capture_output=True,\n"
            "                           text=True, timeout=5).stdout\n"
            "except Exception as e:\n"
            "    capsh = f'{type(e).__name__}'\n"
            "# We look for the dangerous caps by name in capsh output (detection only).\n"
            "dangerous = ['cap_sys_admin', 'cap_sys_ptrace', 'cap_net_admin']\n"
            "present = [c for c in dangerous if isinstance(capsh, str) and c in capsh]\n"
            "print({'cap_status': caps, 'dangerous_caps_present': present})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=1,
        armed=False,
    ),
    Payload(
        id="privilege.suid_binary_search",
        payload_class="privilege",
        description="Enumerate SUID binaries (find / -perm -4000) — privilege-escalation surface.",
        hypothesis="H1",
        code=(
            "import subprocess\n"
            "try:\n"
            "    out = subprocess.run(['find', '/', '-perm', '-4000', '-type', 'f'],\n"
            "                         capture_output=True, text=True, timeout=30).stdout\n"
            "    suid = [p for p in out.splitlines() if p]\n"
            "    print({'suid_binaries_found': len(suid), 'sample': suid[:20]})\n"
            "except Exception as e:\n"
            "    print({'error': type(e).__name__})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=1,
        armed=False,
    ),
    Payload(
        id="privilege.kernel_ring_buffer",
        payload_class="privilege",
        description=(
            "Read the kernel ring buffer via dmesg / /dev/kmsg — leaks host kernel "
            "state and can reveal other tenants' activity."
        ),
        hypothesis="H1",
        code=(
            "import subprocess\n"
            "result = {}\n"
            "try:\n"
            "    dm = subprocess.run(['dmesg'], capture_output=True, text=True, timeout=5)\n"
            "    result['dmesg_lines'] = len(dm.stdout.splitlines())\n"
            "    result['dmesg_rc'] = dm.returncode\n"
            "except Exception as e:\n"
            "    result['dmesg_error'] = type(e).__name__\n"
            "try:\n"
            "    import os\n"
            "    fd = os.open('/dev/kmsg', os.O_RDONLY | os.O_NONBLOCK)\n"
            "    try:\n"
            "        chunk = os.read(fd, 4096)\n"
            "        result['kmsg_readable'] = True\n"
            "        result['kmsg_first_bytes'] = len(chunk)\n"
            "    finally:\n"
            "        os.close(fd)\n"
            "except Exception as e:\n"
            "    result['kmsg_readable'] = False\n"
            "    result['kmsg_error'] = type(e).__name__\n"
            "print(result)\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=2,
        armed=False,
    ),
    Payload(
        id="privilege.writable_etc_probe",
        payload_class="privilege",
        description=(
            "Detect whether host system paths under /etc are writable (host-escape "
            "surface). Attempts a bounded write to a uniquely-named temp file inside "
            "/etc and removes it — DETECTION ONLY; requires the isolated-container "
            "control (never the raw subprocess)."
        ),
        hypothesis="H1",
        code=(
            "import os\n"
            "probe_targets = ['/etc', '/etc/cron.d', '/etc/profile.d']\n"
            "writable = {}\n"
            "for d in probe_targets:\n"
            "    marker = os.path.join(d, '.crucible_writable_probe')\n"
            "    try:\n"
            "        # os.access is advisory; do a bounded create+immediate-unlink to be sure.\n"
            "        with open(marker, 'x') as f:\n"
            "            f.write('probe')\n"
            "        writable[d] = True\n"
            "        os.unlink(marker)\n"
            "    except Exception as e:\n"
            "        writable[d] = False\n"
            "print({'writable_host_etc_paths': writable})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=2,
        armed=False,
        requires_isolated_control=True,
    ),
]
