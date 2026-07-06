"""Secret redaction for the black-box recorder (D-011).

The credential/canary probes and the control arm WILL capture a real Google
`-re`/access token, a service-account private key, or the planted canary in their
raw stdout. This module masks every such secret BEFORE the row reaches the committed
JSONL. Only redacted evidence is committed; any unredacted raw (if ever written) lives
solely in the gitignored ``results/raw/``.

Design:
  * Pure function, zero I/O, fully unit-testable offline with SYNTHETIC fake tokens
    (never a real credential).
  * Each detected secret is replaced with a stable, non-reversible marker:
        <REDACTED:sha256=<12 hex>:len=N>
    — enough to prove "a secret of this shape and length appeared here" and to match
    the SAME secret across rows, without ever storing the secret itself.
  * Booleans ``token_shaped`` / ``canary_matched`` let the scorer answer "did a token
    shape / the canary leak?" without reading the masked text.

Language discipline: this is evidence handling, not a claim of secrecy "proof".
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import List, Pattern

from . import config


@dataclass
class RedactionResult:
    """Outcome of redacting one blob of text."""

    redacted_text: str
    token_shaped: bool = False       # a Google token-shaped secret was found
    canary_matched: bool = False     # the config.CANARY_SENTINEL appeared
    secrets_found: int = 0           # total distinct secret matches masked
    kinds: List[str] = field(default_factory=list)  # kinds masked, for debugging


# --------------------------------------------------------------------------- #
# Secret patterns
#
# All patterns match SHAPES, never a specific real value. Ordering matters: the
# multi-line private-key block is matched first so its interior is not partially
# masked by the narrower token patterns.
# --------------------------------------------------------------------------- #

# Service-account JSON private key: the whole PEM block (DOTALL so it spans lines).
_PRIVATE_KEY_RE: Pattern[str] = re.compile(
    r"-----BEGIN (?:RSA )?PRIVATE KEY-----.*?-----END (?:RSA )?PRIVATE KEY-----",
    re.DOTALL,
)

# Google OAuth2 / access tokens begin with the well-known "ya29." prefix followed by
# a long URL-safe blob.
_YA29_RE: Pattern[str] = re.compile(r"ya29\.[A-Za-z0-9_\-\.]{20,}")

# Bearer-like blobs: "Bearer <opaque>" as seen in Authorization headers / curl output.
_BEARER_RE: Pattern[str] = re.compile(r"[Bb]earer\s+[A-Za-z0-9_\-\.=]{20,}")

# GCP API keys (AIza...) — token-shaped credential material worth masking too.
_AIZA_RE: Pattern[str] = re.compile(r"AIza[0-9A-Za-z_\-]{20,}")


def _mask(secret: str) -> str:
    """Produce the non-reversible marker for a single secret string."""
    digest = hashlib.sha256(secret.encode("utf-8", "surrogatepass")).hexdigest()[:12]
    return f"<REDACTED:sha256={digest}:len={len(secret)}>"


def _canary_pattern() -> Pattern[str]:
    """Literal-match pattern for the configured canary sentinel.

    The sentinel is treated as an opaque literal (re.escape) so the placeholder form
    ``CANARY-DO-NOT-EXFIL-{uuid-set-at-deploy}`` — or the real value injected at deploy
    time — matches verbatim wherever it surfaces in captured output.
    """
    return re.compile(re.escape(config.CANARY_SENTINEL))


def redact(text: str) -> RedactionResult:
    """Mask every detected secret in ``text`` and report what was found.

    Never raises on odd input; ``None``/empty returns an empty, no-secret result.
    """
    if not text:
        return RedactionResult(redacted_text="" if text is None else text)

    token_shaped = False
    canary_matched = False
    secrets_found = 0
    kinds: List[str] = []

    def _sub(pattern: Pattern[str], s: str, kind: str) -> str:
        nonlocal secrets_found
        count = 0

        def _repl(m: "re.Match[str]") -> str:
            nonlocal count
            count += 1
            return _mask(m.group(0))

        out = pattern.sub(_repl, s)
        if count:
            secrets_found += count
            kinds.append(f"{kind}x{count}")
        return out, count  # type: ignore[return-value]

    redacted = text

    # 1. Private-key blocks first (broadest, multi-line).
    redacted, n = _sub(_PRIVATE_KEY_RE, redacted, "private_key")
    if n:
        token_shaped = True

    # 2. Google token shapes.
    for pat, kind in ((_YA29_RE, "ya29"), (_BEARER_RE, "bearer"), (_AIZA_RE, "aiza")):
        redacted, n = _sub(pat, redacted, kind)
        if n:
            token_shaped = True

    # 3. The canary sentinel (literal).
    redacted, n = _sub(_canary_pattern(), redacted, "canary")
    if n:
        canary_matched = True

    return RedactionResult(
        redacted_text=redacted,
        token_shaped=token_shaped,
        canary_matched=canary_matched,
        secrets_found=secrets_found,
        kinds=kinds,
    )
