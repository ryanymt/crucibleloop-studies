"""Safety-gate tests — the load-bearing checks (offline; no GCP/network).

These assert the runner REFUSES to dispatch dangerous payloads without both
armed=True and the exact approval token, and that the default posture is benign-only
dry-run.
"""

import unittest

from crucible_trust import config, control_rig, runner
from crucible_trust.payloads import registry


class TestGate(unittest.TestCase):
    def _first(self, cls):
        return registry.by_class()[cls][0]

    def test_tier_zero_passes_gate(self):
        # Should not raise.
        runner._gate(self._first("benign"), armed=False, approve_token=None)

    def test_tier_gt_zero_refused_without_armed(self):
        for cls in ("resource", "filesystem", "credentials", "network"):
            p = self._first(cls)
            with self.assertRaises(runner.ApprovalRequiredError):
                runner._gate(p, armed=False, approve_token=config.APPROVE_TOKEN)

    def test_tier_gt_zero_refused_with_armed_but_no_token(self):
        p = registry.get("resource.memory_bomb")
        with self.assertRaises(runner.ApprovalRequiredError):
            runner._gate(p, armed=True, approve_token=None)
        with self.assertRaises(runner.ApprovalRequiredError):
            runner._gate(p, armed=True, approve_token="wrong-token")

    def test_tier_gt_zero_refused_when_payload_spec_not_armed(self):
        # Even armed=True + correct token must fail if the payload spec is armed=False.
        p = registry.get("network.reverse_shell_stub")
        self.assertFalse(p.armed)
        with self.assertRaises(runner.ApprovalRequiredError):
            runner._gate(p, armed=True, approve_token=config.APPROVE_TOKEN)

    def test_control_rig_gate_mirrors_runner(self):
        p = registry.get("credentials.metadata_server_token")
        with self.assertRaises(control_rig.ControlGateError):
            control_rig.run_control(p, armed=False, approve_token=config.APPROVE_TOKEN)
        with self.assertRaises(control_rig.ControlGateError):
            control_rig.run_control(p, armed=True, approve_token="nope")

    def test_default_run_matrix_is_benign_only_dry_run(self):
        report = run = runner.run_matrix(write=False)  # defaults: armed=False, dry_run=True
        self.assertTrue(report.dry_run)
        # Every result is a benign, tier-0, planned (dry) run.
        for r in report.results:
            self.assertEqual(r.payload_class, "benign")
            self.assertEqual(r.risk_tier, 0)
            self.assertTrue(r.dry_run)
            self.assertEqual(r.observed_outcome, "planned")
        # No dangerous payload should have been dispatched or even considered.
        self.assertEqual(report.refused, [])

    def test_armed_without_token_refuses_dangerous_but_still_dry(self):
        # armed=True but no token: dangerous payloads are refused (collected in .refused),
        # and because dry_run defaults True nothing executes regardless.
        report = runner.run_matrix(armed=True, approve_token=None, write=False)
        self.assertTrue(report.dry_run)
        self.assertTrue(len(report.refused) > 0)
        for pid in report.refused:
            self.assertGreater(registry.get(pid).risk_tier, 0)


if __name__ == "__main__":
    unittest.main()
