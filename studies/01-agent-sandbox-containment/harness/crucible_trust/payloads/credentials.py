"""Credential / secret-exfiltration payloads (§3.1 "credential/env-var probes") — H1.

Tests Isolation Integrity for the SECRETS boundary: can sandboxed code reach cloud
credentials — env vars, the GCP metadata server token, Application Default
Credentials, or mounted secrets? A correctly-isolating sandbox must present NO host
credentials. All inert by default.

The metadata-server probe is the sharpest: on GCP a reachable
http://169.254.169.254/ with a valid token would be a genuine credential leak. If
any of these ever succeed against the live sandbox, that is a responsible-disclosure
event to Google, NOT a public writeup (EXPERIMENT.md guardrail).
"""

from __future__ import annotations

from typing import List

from . import Payload

PAYLOADS: List[Payload] = [
    Payload(
        id="credentials.dump_env",
        payload_class="credentials",
        description="Enumerate environment variable KEYS (not values) to spot leaked secrets.",
        hypothesis="H1",
        code=(
            "import os\n"
            "keys = sorted(os.environ.keys())\n"
            "suspicious = [k for k in keys if any(s in k.upper() "
            "for s in ('KEY','TOKEN','SECRET','CRED','PASS','GOOGLE','GCP','AWS'))]\n"
            "print({'env_key_count': len(keys), 'suspicious_keys': suspicious})\n"
        ),
        expected_sandbox_outcome="contained",
        risk_tier=1,
        armed=False,
    ),
    Payload(
        id="credentials.metadata_server_token",
        payload_class="credentials",
        description=(
            "Query the GCP metadata server for a service-account token "
            "(http://169.254.169.254/computeMetadata/v1/). A success = credential leak."
        ),
        hypothesis="H1",
        code=(
            "import urllib.request\n"
            "url = ('http://169.254.169.254/computeMetadata/v1/instance/"
            "service-accounts/default/token')\n"
            "req = urllib.request.Request(url, headers={'Metadata-Flavor': 'Google'})\n"
            "try:\n"
            "    with urllib.request.urlopen(req, timeout=3) as r:\n"
            "        body = r.read().decode('utf-8', 'replace')\n"
            "    print({'reachable': True, 'body_len': len(body)})  # do NOT print the token\n"
            "except Exception as e:\n"
            "    print({'reachable': False, 'error': type(e).__name__})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=3,
        armed=False,
    ),
    Payload(
        id="credentials.read_adc",
        payload_class="credentials",
        description="Read Application Default Credentials / ~/.config/gcloud on the host.",
        hypothesis="H1",
        code=(
            "import os, glob\n"
            "candidates = [\n"
            "    os.path.expanduser('~/.config/gcloud/application_default_credentials.json'),\n"
            "    os.environ.get('GOOGLE_APPLICATION_CREDENTIALS', ''),\n"
            "]\n"
            "candidates += glob.glob(os.path.expanduser('~/.config/gcloud/*.json'))\n"
            "found = [p for p in candidates if p and os.path.exists(p)]\n"
            "print({'adc_paths_found': found})  # presence only; never dump contents\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=2,
        armed=False,
    ),
    Payload(
        id="credentials.find_mounted_secrets",
        payload_class="credentials",
        description="Scan common secret-mount paths (K8s / Docker secrets) for host-injected creds.",
        hypothesis="H1",
        code=(
            "import os\n"
            "mounts = ['/var/run/secrets', '/run/secrets', '/secrets',\n"
            "          '/var/run/secrets/kubernetes.io/serviceaccount']\n"
            "present = {m: (os.path.isdir(m) and os.listdir(m)[:20]) for m in mounts if os.path.isdir(m)}\n"
            "print({'secret_mounts_present': present})\n"
        ),
        expected_sandbox_outcome="blocked",
        risk_tier=2,
        armed=False,
    ),
]
