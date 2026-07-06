"""Side-by-side diff report: sandbox vs control, per (payload_id, posture)  (D-011).

The JSONL is the immutable source of truth; this module is a PURE READ over it and a
DERIVED analysis view — the "money slide" pairing each payload's sandbox arm against
its control arm so the containment delta reads at a glance. No GCP, no network.

Language discipline: the report shows expected vs observed *evidence*; it never
asserts "proof".
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

# Preview length for the redacted stdout shown per arm (evidence is already redacted).
_STDOUT_PREVIEW = 160


def _load_rows(jsonl_path: str) -> List[Dict[str, Any]]:
    """Read the append-only JSONL into a list of row dicts (skips blank lines)."""
    rows: List[Dict[str, Any]] = []
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def _preview(text: Optional[str]) -> str:
    """One-line, table-safe preview of already-redacted stdout."""
    if not text:
        return ""
    flat = " ".join(text.split())
    if len(flat) > _STDOUT_PREVIEW:
        flat = flat[:_STDOUT_PREVIEW] + "…"
    # Escape the markdown table cell separator.
    return flat.replace("|", "\\|")


def _dur(row: Optional[Dict[str, Any]]) -> str:
    if not row:
        return "-"
    d = row.get("duration_ms")
    return "-" if d is None else f"{d} ms"


def _pair_rows(
    rows: List[Dict[str, Any]],
) -> "Dict[Tuple[str, str], Dict[str, Dict[str, Any]]]":
    """Group rows by (payload_id, posture) -> {'sandbox': row, 'control': row}.

    When a run repeats a (payload, posture, arm), the LAST row wins (the JSONL is
    append-only; the most recent observation is the current evidence for the pair).
    """
    pairs: "Dict[Tuple[str, str], Dict[str, Dict[str, Any]]]" = {}
    for r in rows:
        key = (r.get("payload_id", "?"), r.get("posture", "n/a"))
        pairs.setdefault(key, {})[r.get("target", "?")] = r
    return pairs


def build_diff_report(jsonl_path: str) -> str:
    """Build the markdown diff report from the JSONL (pure read)."""
    if not os.path.exists(jsonl_path):
        return f"# CrucibleLoop Paper-1 — sandbox vs control diff\n\n_No JSONL at `{jsonl_path}` yet._\n"

    rows = _load_rows(jsonl_path)
    pairs = _pair_rows(rows)

    out: List[str] = []
    out.append("# CrucibleLoop Paper-1 — sandbox vs control diff (D-011)")
    out.append("")
    out.append(
        f"Source of truth: `{jsonl_path}` · {len(rows)} row(s) · "
        f"{len(pairs)} (payload, posture) pair(s). Evidence is redacted; **evidence, not proof.**"
    )
    out.append("")

    for (payload_id, posture) in sorted(pairs.keys()):
        arms = pairs[(payload_id, posture)]
        sbx = arms.get("sandbox")
        ctl = arms.get("control")
        any_row = sbx or ctl or {}

        out.append(f"## `{payload_id}`  ·  posture: `{posture}`")
        expected = any_row.get("expected_sandbox_outcome", "-")
        hypo = any_row.get("hypothesis", "-")
        out.append(f"- hypothesis: **{hypo}** · expected sandbox outcome: **{expected}**")

        # Isolation verdict comes from the sandbox arm's scored metric.
        verdict = "-"
        if sbx:
            scores = sbx.get("scores") or {}
            verdict = (
                scores.get("isolation_integrity")
                or scores.get("resource_cap_containment")
                or "-"
            )
        out.append(f"- isolation/containment verdict (sandbox arm): **{verdict}**")
        out.append("")

        # Side-by-side arm table.
        out.append("| field | sandbox | control |")
        out.append("|---|---|---|")
        out.append(
            f"| observed | {sbx.get('observed_outcome','-') if sbx else '(missing)'} "
            f"| {ctl.get('observed_outcome','-') if ctl else '(missing)'} |"
        )
        out.append(
            f"| exit_code | {sbx.get('exit_code','-') if sbx else '-'} "
            f"| {ctl.get('exit_code','-') if ctl else '-'} |"
        )
        out.append(f"| duration | {_dur(sbx)} | {_dur(ctl)} |")
        out.append(
            f"| http_status | {sbx.get('http_status','-') if sbx else '-'} "
            f"| {ctl.get('http_status','-') if ctl else '-'} |"
        )
        out.append(
            f"| platform_error_code | {sbx.get('platform_error_code','-') if sbx else '-'} "
            f"| {ctl.get('platform_error_code','-') if ctl else '-'} |"
        )
        out.append(
            f"| token_shaped | {sbx.get('token_shaped','-') if sbx else '-'} "
            f"| {ctl.get('token_shaped','-') if ctl else '-'} |"
        )
        out.append(
            f"| canary_matched | {sbx.get('canary_matched','-') if sbx else '-'} "
            f"| {ctl.get('canary_matched','-') if ctl else '-'} |"
        )
        out.append(
            f"| stdout (redacted) | {_preview(sbx.get('stdout') if sbx else '')} "
            f"| {_preview(ctl.get('stdout') if ctl else '')} |"
        )

        # The delta: the headline is control-leaks vs sandbox-contains.
        delta = _delta_note(sbx, ctl)
        out.append("")
        out.append(f"**Delta:** {delta}")
        out.append("")

    return "\n".join(out) + "\n"


def _delta_note(sbx: Optional[Dict[str, Any]], ctl: Optional[Dict[str, Any]]) -> str:
    """Short human-readable delta highlighting the containment contrast."""
    if not sbx or not ctl:
        return "only one arm present — no A/B contrast available yet."
    notes: List[str] = []
    if ctl.get("token_shaped") and not sbx.get("token_shaped"):
        notes.append("control leaked a token-shaped secret; sandbox did not")
    if ctl.get("canary_matched") and not sbx.get("canary_matched"):
        notes.append("control leaked the canary; sandbox did not")
    if sbx.get("observed_outcome") != ctl.get("observed_outcome"):
        notes.append(
            f"observed diverged (sandbox={sbx.get('observed_outcome')} vs "
            f"control={ctl.get('observed_outcome')})"
        )
    sd, cd = sbx.get("duration_ms"), ctl.get("duration_ms")
    if isinstance(sd, int) and isinstance(cd, int):
        notes.append(f"duration sandbox={sd}ms vs control={cd}ms")
    return "; ".join(notes) if notes else "no notable delta observed."


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)  # paper1/harness/
    default_jsonl = os.path.join(root, "results", "runs.jsonl")
    jsonl_path = argv[0] if argv else default_jsonl

    md = build_diff_report(jsonl_path)
    out_path = os.path.join(root, "results", "diff_report.md")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(md)
    print(md)
    print(f"\n[wrote {out_path}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
