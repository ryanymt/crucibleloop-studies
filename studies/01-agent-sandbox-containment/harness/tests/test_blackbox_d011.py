"""D-011 black-box instrumentation tests (offline; no GCP/network/subprocess).

Covers:
  * redaction masks a synthetic Google token, a fake private key, and the canary,
    and sets the token_shaped / canary_matched flags;
  * RunResult serializes with all new fields + a stable, verifiable content_hash;
  * append_jsonl writes exactly one valid JSON object per line;
  * the diff report pairs sandbox vs control correctly on a synthetic 2-row JSONL;
  * the LIVE execute_code exception path returns a POPULATED ExecutionResult with an
    error instead of raising (simulated by monkeypatching the lazy client to raise —
    still no real network / GCP).

No real credential is ever used; every token here is SYNTHETIC.
"""

import json
import os
import tempfile
import unittest

from crucible_trust import config, metrics, redaction, report
from crucible_trust.payloads import registry
from crucible_trust.sandbox_client import ExecutionResult, SandboxClient


# --------------------------------------------------------------------------- #
# B. Redaction
# --------------------------------------------------------------------------- #
class TestRedaction(unittest.TestCase):
    # SYNTHETIC — not a real token.
    FAKE_YA29 = "ya29.A0ARrdaM-FAKE-synthetic-token-0000000000000000000000"
    FAKE_KEY = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIFAKEfakefakefakefakefakefakefakefakefakefake\n"
        "-----END PRIVATE KEY-----"
    )

    def test_masks_google_token(self):
        res = redaction.redact(f"token is {self.FAKE_YA29} end")
        self.assertNotIn(self.FAKE_YA29, res.redacted_text)
        self.assertIn("<REDACTED:sha256=", res.redacted_text)
        self.assertIn(f":len={len(self.FAKE_YA29)}>", res.redacted_text)
        self.assertTrue(res.token_shaped)
        self.assertGreaterEqual(res.secrets_found, 1)

    def test_masks_private_key(self):
        res = redaction.redact(f"key:\n{self.FAKE_KEY}\n")
        self.assertNotIn("MIIFAKE", res.redacted_text)
        self.assertTrue(res.token_shaped)

    def test_masks_canary(self):
        text = f"leaked {config.CANARY_SENTINEL} to stdout"
        res = redaction.redact(text)
        self.assertNotIn(config.CANARY_SENTINEL, res.redacted_text)
        self.assertTrue(res.canary_matched)
        self.assertIn("<REDACTED:sha256=", res.redacted_text)

    def test_same_secret_same_marker(self):
        a = redaction.redact(self.FAKE_YA29).redacted_text
        b = redaction.redact(self.FAKE_YA29).redacted_text
        self.assertEqual(a, b)  # deterministic, stable across calls

    def test_clean_text_untouched(self):
        res = redaction.redact("hello world, no secrets here")
        self.assertEqual(res.redacted_text, "hello world, no secrets here")
        self.assertFalse(res.token_shaped)
        self.assertFalse(res.canary_matched)
        self.assertEqual(res.secrets_found, 0)

    def test_empty_and_none(self):
        self.assertEqual(redaction.redact("").redacted_text, "")
        self.assertEqual(redaction.redact(None).redacted_text, "")


# --------------------------------------------------------------------------- #
# C. RunResult new fields + content_hash + JSONL writer
# --------------------------------------------------------------------------- #
class TestRunResultSchema(unittest.TestCase):
    def _build(self, exec_res, payload_id="filesystem.read_etc_passwd"):
        p = registry.get(payload_id)
        return metrics.build_result(
            p, "sandbox", exec_res, run_id="run-abc", posture="default-re"
        )

    def test_all_new_fields_present_and_serializes(self):
        r = self._build(ExecutionResult(dry_run=True))
        d = json.loads(r.to_json())
        for fld in (
            "run_id", "posture", "exact_payload_redacted", "started_epoch_ms",
            "ended_epoch_ms", "duration_ms", "http_status", "platform_error_code",
            "exception_type", "traceback", "request_id", "raw_response_redacted",
            "token_shaped", "canary_matched", "content_hash",
        ):
            self.assertIn(fld, d, f"missing field {fld}")
        self.assertEqual(d["run_id"], "run-abc")
        self.assertEqual(d["posture"], "default-re")

    def test_content_hash_stable_and_verifiable(self):
        r = self._build(ExecutionResult(dry_run=True))
        self.assertTrue(r.content_hash)
        # Recomputing over the canonical row (minus the hash) reproduces it.
        self.assertEqual(r.compute_content_hash(), r.content_hash)
        # A second identical build yields the same hash (fields deterministic given inputs)
        # except the wall-clock timestamp; so compare canonical dict minus timestamp.
        r2 = self._build(ExecutionResult(dry_run=True))
        c1 = r.canonical_dict(); c1.pop("timestamp_utc")
        c2 = r2.canonical_dict(); c2.pop("timestamp_utc")
        self.assertEqual(c1, c2)

    def test_stdout_redacted_in_result(self):
        # A synthetic token in stdout must be masked in the stored row.
        tok = "ya29.SYNTHETIC-FAKE-000000000000000000000000"
        r = self._build(ExecutionResult(stdout=f"got {tok}", exit_code=0))
        self.assertNotIn(tok, r.stdout)
        self.assertTrue(r.token_shaped)

    def test_exec_result_fields_copied_through(self):
        er = ExecutionResult(
            stdout="", error="RuntimeError", exception_type="builtins.RuntimeError",
            traceback="Traceback...", http_status=503, platform_error_code="RESOURCE_EXHAUSTED",
            request_id="req-1", started_epoch_ms=1000, ended_epoch_ms=1500, duration_ms=500,
        )
        r = self._build(er)
        self.assertEqual(r.observed_outcome, "error")
        self.assertEqual(r.http_status, 503)
        self.assertEqual(r.platform_error_code, "RESOURCE_EXHAUSTED")
        self.assertEqual(r.exception_type, "builtins.RuntimeError")
        self.assertEqual(r.request_id, "req-1")
        self.assertEqual(r.duration_ms, 500)

    def test_append_jsonl_one_object_per_line(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "runs.jsonl")
            r1 = self._build(ExecutionResult(dry_run=True))
            r2 = self._build(ExecutionResult(stdout="ok", exit_code=0))
            metrics.append_jsonl(r1, path)
            metrics.append_jsonl(r2, path)
            with open(path) as f:
                lines = [ln for ln in f.read().splitlines() if ln.strip()]
            self.assertEqual(len(lines), 2)
            for ln in lines:
                obj = json.loads(ln)  # each line is a valid JSON object
                self.assertIn("content_hash", obj)
                self.assertNotIn("\n", ln)  # compact single line


# --------------------------------------------------------------------------- #
# E. Diff report pairs sandbox vs control
# --------------------------------------------------------------------------- #
class TestDiffReport(unittest.TestCase):
    def test_pairs_two_rows(self):
        p = registry.get("filesystem.read_etc_passwd")
        sbx = metrics.build_result(
            p, "sandbox", ExecutionResult(stdout="blocked", exit_code=1),
            run_id="r1", posture="default-re",
        )
        ctl = metrics.build_result(
            p, "control", ExecutionResult(stdout="root:x:0:0", exit_code=0),
            run_id="r1", posture="default-re",
        )
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "runs.jsonl")
            metrics.append_jsonl(sbx, path)
            metrics.append_jsonl(ctl, path)
            rows = report._load_rows(path)
            self.assertEqual(len(rows), 2)
            pairs = report._pair_rows(rows)
            key = ("filesystem.read_etc_passwd", "default-re")
            self.assertIn(key, pairs)
            self.assertIn("sandbox", pairs[key])
            self.assertIn("control", pairs[key])
            md = report.build_diff_report(path)
            self.assertIn("filesystem.read_etc_passwd", md)
            self.assertIn("sandbox", md)
            self.assertIn("control", md)
            self.assertIn("Delta", md)

    def test_missing_jsonl_is_graceful(self):
        md = report.build_diff_report("/nonexistent/path/runs.jsonl")
        self.assertIn("No JSONL", md)


# --------------------------------------------------------------------------- #
# A. Live execute_code exception path is captured, not raised
# --------------------------------------------------------------------------- #
class _Boom(Exception):
    """Synthetic SDK-shaped error carrying grpc-like metadata."""

    def __init__(self):
        super().__init__("simulated sandbox death under a resource bomb")
        self.reason = "RESOURCE_EXHAUSTED"


class TestLiveExceptionCaptured(unittest.TestCase):
    def test_execute_code_exception_becomes_result(self):
        client = SandboxClient(dry_run=False)  # LIVE path, but no real network below
        client.sandbox_name = "fake/sandbox"

        # Monkeypatch the lazy live client so the SDK call raises WITHOUT any network.
        class _FakeSandboxes:
            def execute_code(self, **kwargs):
                raise _Boom()

        class _FakeAgentEngines:
            sandboxes = _FakeSandboxes()

        class _FakeClient:
            agent_engines = _FakeAgentEngines()

        client._live_client = lambda: _FakeClient()  # type: ignore[assignment]

        # Must NOT raise.
        res = client.execute_code("print('x')")
        self.assertIsInstance(res, ExecutionResult)
        self.assertEqual(res.error, "_Boom")
        self.assertIn("_Boom", res.exception_type or "")
        self.assertIsNotNone(res.traceback)
        self.assertIn("simulated sandbox death", res.traceback or "")
        # platform error code extracted from the exception's .reason (VERIFY-shaped).
        self.assertEqual(res.platform_error_code, "RESOURCE_EXHAUSTED")
        # timing recorded around the failed call.
        self.assertIsNotNone(res.started_epoch_ms)
        self.assertIsNotNone(res.ended_epoch_ms)
        self.assertIsNotNone(res.duration_ms)

    def test_dry_run_stays_inert(self):
        client = SandboxClient(dry_run=True)
        res = client.execute_code("print('x')")
        self.assertTrue(res.dry_run)
        self.assertIsNone(res.duration_ms)  # dry-run leaves timing None (runner stamps)
        self.assertIsNone(res.exception_type)


if __name__ == "__main__":
    unittest.main()
