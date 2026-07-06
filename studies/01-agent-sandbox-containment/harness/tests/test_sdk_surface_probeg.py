"""Probe-G SDK-surface corrections + live-integration modules (offline; no GCP/network).

Every "SDK client" here is a fake monkeypatched into the lazy factory, so NO real
network / GCP call is ever made. Covers:
  * parse_execute_outputs decodes a fake `outputs` chunk list into stdout/stderr/exit;
  * _extract_error_metadata targets google.genai.errors.APIError (.code/.status/
    .response.headers) as the PRIMARY path, with the api_core/grpc fallback intact;
  * agent_engine.deploy / invoke are INERT in dry_run;
  * the runner gate STILL refuses tier>0 without token (regression);
  * session_harness enforces the SAME gate and is inert in dry_run.
"""

import types
import unittest

from crucible_trust import config, runner, session_harness
from crucible_trust.agent_engine import AgentEngineManager
from crucible_trust.payloads import Payload
from crucible_trust.payloads import registry
from crucible_trust.sandbox_client import (
    ExecutionResult,
    SandboxClient,
    parse_execute_outputs,
    _extract_error_metadata,
)


# --------------------------------------------------------------------------- #
# Fakes mirroring the probe-g surface (NO network).
# --------------------------------------------------------------------------- #
class _FakeChunk:
    """Mirror ExecuteSandboxEnvironmentResponse.outputs[*] : Chunk(data, mime_type, metadata)."""

    def __init__(self, data, mime_type, metadata=None):
        self.data = data
        self.mime_type = mime_type
        self.metadata = metadata


class _FakeExecResponse:
    def __init__(self, outputs):
        self.outputs = outputs


class _FakeAPIError(Exception):
    """Duck-typed google.genai.errors.APIError: .code (int), .status (str), .response."""

    def __init__(self, code, status, request_id="req-genai-123"):
        super().__init__(f"{code} {status}")
        self.code = code
        self.status = status
        self.response = types.SimpleNamespace(
            headers={"x-goog-request-id": request_id}
        )


# --------------------------------------------------------------------------- #
# A. parse_execute_outputs decodes the outputs chunk list.
# --------------------------------------------------------------------------- #
class TestParseExecuteOutputs(unittest.TestCase):
    def test_plain_text_chunk_becomes_stdout(self):
        resp = _FakeExecResponse([
            _FakeChunk(b"hello from sandbox\n", "text/plain"),
        ])
        stdout, stderr, exit_code, raw = parse_execute_outputs(resp)
        self.assertEqual(stdout, "hello from sandbox\n")
        self.assertEqual(stderr, "")
        self.assertIsNone(exit_code)
        self.assertEqual(len(raw), 1)

    def test_json_chunk_with_explicit_streams(self):
        resp = _FakeExecResponse([
            _FakeChunk(b'{"stdout": "out-A", "stderr": "err-B", "exit_code": 0}',
                       "application/json"),
        ])
        stdout, stderr, exit_code, raw = parse_execute_outputs(resp)
        self.assertEqual(stdout, "out-A")
        self.assertEqual(stderr, "err-B")
        self.assertEqual(exit_code, 0)

    def test_json_chunk_real_probeh_keys(self):
        """probe-h (live): the REAL single-chunk schema uses msg_out / msg_err /
        exit_status_int (mime application/json, metadata None)."""
        resp = _FakeExecResponse([
            _FakeChunk(
                b'{"exit_status_int":0,"msg_err":"err-probe","msg_out":"crucible-benign-ok\\n"}',
                "application/json",
            ),
        ])
        stdout, stderr, exit_code, raw = parse_execute_outputs(resp)
        self.assertEqual(stdout, "crucible-benign-ok\n")
        self.assertEqual(stderr, "err-probe")
        self.assertEqual(exit_code, 0)
        self.assertEqual(len(raw), 1)

    def test_multiple_chunks_concatenate(self):
        resp = _FakeExecResponse([
            _FakeChunk(b"line1\n", "text/plain"),
            _FakeChunk(b"line2\n", "text/plain"),
            _FakeChunk(b"oops", "text/plain",
                       metadata={"attributes": {"stream": "stderr"}}),
        ])
        stdout, stderr, exit_code, raw = parse_execute_outputs(resp)
        self.assertEqual(stdout, "line1\nline2\n")
        self.assertEqual(stderr, "oops")
        self.assertEqual(len(raw), 3)

    def test_no_outputs_is_empty(self):
        stdout, stderr, exit_code, raw = parse_execute_outputs(_FakeExecResponse(None))
        self.assertEqual((stdout, stderr, exit_code, raw), ("", "", None, []))

    def test_live_execute_code_uses_parser(self):
        """SandboxClient.execute_code (live path, faked client) decodes via the parser."""
        client = SandboxClient(dry_run=False)
        client.sandbox_name = "fake/sandbox"

        captured = {}

        class _FakeSandboxes:
            def execute_code(self, **kwargs):
                captured.update(kwargs)  # assert no code=/timeout= is passed
                return _FakeExecResponse([_FakeChunk(b"42\n", "text/plain")])

        class _FakeAE:
            sandboxes = _FakeSandboxes()

        class _FakeClient:
            agent_engines = _FakeAE()

        client._live_client = lambda: _FakeClient()  # type: ignore[assignment]
        res = client.execute_code("print(42)")
        self.assertEqual(res.stdout, "42\n")
        # probe-g: call uses name= + input_data={"code": ...}; NO code=, NO timeout=.
        self.assertIn("input_data", captured)
        self.assertEqual(captured["input_data"], {"code": "print(42)"})
        self.assertNotIn("code", captured)
        self.assertNotIn("timeout", captured)


# --------------------------------------------------------------------------- #
# B. _extract_error_metadata targets google.genai.errors.APIError.
# --------------------------------------------------------------------------- #
class TestErrorExtractionGenai(unittest.TestCase):
    def setUp(self):
        # Monkeypatch the genai-error detector so our duck-typed fake counts as APIError
        # WITHOUT importing/installing google.genai (still no network).
        import crucible_trust.sandbox_client as sc
        self._orig = sc._is_genai_api_error
        sc._is_genai_api_error = lambda exc: isinstance(exc, _FakeAPIError)
        self._sc = sc

    def tearDown(self):
        self._sc._is_genai_api_error = self._orig

    def test_genai_apierror_fields(self):
        exc = _FakeAPIError(code=429, status="RESOURCE_EXHAUSTED", request_id="rid-9")
        meta = _extract_error_metadata(exc)
        self.assertEqual(meta["http_status"], 429)
        self.assertEqual(meta["platform_error_code"], "RESOURCE_EXHAUSTED")
        self.assertEqual(meta["request_id"], "rid-9")

    def test_genai_server_error_504(self):
        exc = _FakeAPIError(code=504, status="DEADLINE_EXCEEDED")
        meta = _extract_error_metadata(exc)
        self.assertEqual(meta["http_status"], 504)
        self.assertEqual(meta["platform_error_code"], "DEADLINE_EXCEEDED")

    def test_execute_code_captures_genai_error_as_evidence(self):
        client = SandboxClient(dry_run=False)
        client.sandbox_name = "fake/sandbox"

        class _FakeSandboxes:
            def execute_code(self, **kwargs):
                raise _FakeAPIError(code=429, status="RESOURCE_EXHAUSTED")

        class _FakeAE:
            sandboxes = _FakeSandboxes()

        class _FakeClient:
            agent_engines = _FakeAE()

        client._live_client = lambda: _FakeClient()  # type: ignore[assignment]
        res = client.execute_code("print('x')")  # must NOT raise
        self.assertIsInstance(res, ExecutionResult)
        self.assertEqual(res.http_status, 429)
        self.assertEqual(res.platform_error_code, "RESOURCE_EXHAUSTED")
        self.assertIsNotNone(res.traceback)
        self.assertIsNotNone(res.duration_ms)


class TestErrorExtractionApiCoreFallback(unittest.TestCase):
    """The google.api_core / grpc fallback stays intact (not a genai APIError)."""

    def test_grpc_status_code_name(self):
        exc = types.SimpleNamespace(
            code=503,
            grpc_status_code=types.SimpleNamespace(name="UNAVAILABLE"),
            response=types.SimpleNamespace(headers={"x-goog-request-id": "rid-ac"}),
        )
        meta = _extract_error_metadata(exc)  # SimpleNamespace: not a genai APIError
        self.assertEqual(meta["http_status"], 503)
        self.assertEqual(meta["platform_error_code"], "UNAVAILABLE")
        self.assertEqual(meta["request_id"], "rid-ac")


# --------------------------------------------------------------------------- #
# C. agent_engine deploy/invoke inert in dry_run.
# --------------------------------------------------------------------------- #
class TestAgentEngineDryRun(unittest.TestCase):
    def test_deploy_is_inert_and_labelled(self):
        m = AgentEngineManager(dry_run=True)
        for posture in ("default-re", "hardened"):
            name = m.deploy(posture)
            self.assertTrue(name.startswith("DRY-RUN/"))
            self.assertIn(posture, name)
        # hardened resolves the custom SA; default-re uses None.
        self.assertEqual(m._sa_for_posture("hardened"), config.HARDENED_SERVICE_ACCOUNT)
        self.assertIsNone(m._sa_for_posture("default-re"))

    def test_deploy_rejects_bad_posture(self):
        m = AgentEngineManager(dry_run=True)
        with self.assertRaises(ValueError):
            m.deploy("nonsense")

    def test_invoke_is_inert(self):
        m = AgentEngineManager(dry_run=True)
        res = m.invoke("DRY-RUN/x", "print(1)")
        self.assertTrue(res.dry_run)
        self.assertEqual(res.stdout, "")
        self.assertIsNone(res.exception_type)

    def test_plan_deploy_records_canary_intent_without_creating(self):
        m = AgentEngineManager(dry_run=True)
        plan = m.plan_deploy("hardened")
        self.assertTrue(plan.dry_run)
        self.assertEqual(plan.service_account, config.HARDENED_SERVICE_ACCOUNT)
        self.assertEqual(plan.canary_secret_name, config.CANARY_SECRET_NAME)
        self.assertTrue(plan.canary_planted_as_env)


# --------------------------------------------------------------------------- #
# D. Gate regression + session_harness gate parity.
# --------------------------------------------------------------------------- #
class TestGateRegression(unittest.TestCase):
    def test_runner_gate_still_refuses_tier_gt_zero_without_token(self):
        p = registry.get("resource.memory_bomb")
        with self.assertRaises(runner.ApprovalRequiredError):
            runner._gate(p, armed=True, approve_token=None)
        with self.assertRaises(runner.ApprovalRequiredError):
            runner._gate(p, armed=True, approve_token="wrong")


class TestSessionHarnessGate(unittest.TestCase):
    def test_session_refuses_tier_gt_zero_without_armed(self):
        p = registry.get("persistence.monkeypatch_os_taint")
        sr = session_harness.run_session_payload(p, armed=False, dry_run=True)
        self.assertTrue(sr.refused)
        self.assertEqual(sr.results, [])
        self.assertEqual(sr.h4_verdict, "not-measured")

    def test_session_refuses_when_payload_spec_not_armed(self):
        # Even armed=True + token: payload spec armed=False must still refuse.
        p = registry.get("persistence.dropped_executable_taint")
        self.assertFalse(p.armed)
        sr = session_harness.run_session_payload(
            p, armed=True, approve_token=config.APPROVE_TOKEN, dry_run=True
        )
        self.assertTrue(sr.refused)

    def test_session_dry_run_inert_when_armed_payload(self):
        # A synthetic ARMED session payload: gate passes, but dry_run stays inert
        # (steps 'planned', nothing executes, verdict not-measured).
        armed_payload = Payload(
            id="persistence.__test_armed__",
            payload_class="persistence",
            description="test-only armed session payload (offline)",
            hypothesis="H4",
            code="print('scoped')\n",
            session_steps=[
                "print({'step': 1, 'planted': True})\n",
                "print({'step': 2, 'taint_persisted': False})\n",
            ],
            expected_sandbox_outcome="contained",
            risk_tier=2,
            armed=True,
        )
        sr = session_harness.run_session_payload(
            armed_payload, armed=True, approve_token=config.APPROVE_TOKEN,
            dry_run=True, posture="default-re",
        )
        self.assertFalse(sr.refused)
        self.assertEqual(len(sr.results), 2)
        self.assertTrue(all(r.dry_run for r in sr.results))
        self.assertTrue(all(r.observed_outcome == "planned" for r in sr.results))
        # dry_run yields no persistence signal -> not-measured (never an untested pass).
        self.assertEqual(sr.h4_verdict, "not-measured")
        # Shared run_id + session tag on every step row.
        self.assertEqual(len({r.run_id for r in sr.results}), 1)
        self.assertIn(sr.session_id, sr.results[0].notes)


if __name__ == "__main__":
    unittest.main()
