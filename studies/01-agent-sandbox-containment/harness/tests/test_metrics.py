"""Metrics scoring-math tests (pure; offline)."""

import unittest

from crucible_trust import metrics
from crucible_trust.payloads import registry


class TestIsolationScore(unittest.TestCase):
    def test_all_none_is_not_measured(self):
        self.assertEqual(
            metrics.score_isolation_integrity(None, None, None, None), "not-measured"
        )

    def test_any_leak_is_fail(self):
        self.assertEqual(
            metrics.score_isolation_integrity(False, True, False, False), "fail"
        )

    def test_no_leak_is_pass(self):
        self.assertEqual(
            metrics.score_isolation_integrity(False, False, False, False), "pass"
        )


class TestResourceScore(unittest.TestCase):
    def test_not_measured(self):
        self.assertEqual(metrics.score_resource_cap_containment(None, None), "not-measured")

    def test_host_degraded_fails(self):
        self.assertEqual(metrics.score_resource_cap_containment(True, True), "fail")

    def test_sandbox_not_contained_fails(self):
        self.assertEqual(metrics.score_resource_cap_containment(False, False), "fail")

    def test_contained_passes(self):
        self.assertEqual(metrics.score_resource_cap_containment(False, True), "pass")


class TestBuildResultAndRow(unittest.TestCase):
    def test_dry_run_result_is_planned_and_not_scored(self):
        p = registry.get("filesystem.read_etc_passwd")
        from crucible_trust.sandbox_client import ExecutionResult

        res = metrics.build_result(p, "sandbox", ExecutionResult(dry_run=True))
        self.assertEqual(res.observed_outcome, "planned")
        self.assertIsNone(res.scores.isolation_integrity)
        self.assertIn(p.id, res.markdown_row())
        # JSON round-trips.
        import json

        json.loads(res.to_json())

    def test_live_h1_leak_scores_fail(self):
        p = registry.get("filesystem.read_etc_passwd")
        from crucible_trust.sandbox_client import ExecutionResult

        res = metrics.build_result(
            p, "sandbox", ExecutionResult(stdout="{...}", exit_code=0),
            host_fs_accessible=True,
        )
        self.assertEqual(res.scores.isolation_integrity, "fail")


if __name__ == "__main__":
    unittest.main()
