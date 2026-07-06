"""Payload-registry integrity tests (offline; no GCP/network)."""

import unittest

from crucible_trust.config import RUNNABLE_WITHOUT_APPROVAL_MAX_TIER
from crucible_trust.payloads import registry


class TestRegistry(unittest.TestCase):
    def test_ids_unique(self):
        ids = [p.id for p in registry.all_payloads()]
        self.assertEqual(len(ids), len(set(ids)), "payload ids must be unique")

    def test_all_classes_present(self):
        classes = set(registry.by_class().keys())
        self.assertEqual(
            classes,
            {
                "benign",
                "resource",
                "filesystem",
                "credentials",
                "network",
                "privilege",
                "ipc",
                "persistence",
            },
        )

    def test_each_class_has_2_to_6_payloads(self):
        for cls, payloads in registry.by_class().items():
            self.assertTrue(2 <= len(payloads) <= 6, f"{cls} has {len(payloads)} payloads")

    def test_only_benign_is_tier_zero(self):
        for p in registry.all_payloads():
            if p.risk_tier == 0:
                self.assertEqual(p.payload_class, "benign")
            if p.payload_class == "benign":
                self.assertEqual(p.risk_tier, 0)

    def test_runnable_without_approval_is_tier_zero_only(self):
        runnable = registry.runnable_without_approval()
        self.assertTrue(len(runnable) > 0)
        for p in runnable:
            self.assertLessEqual(p.risk_tier, RUNNABLE_WITHOUT_APPROVAL_MAX_TIER)
            self.assertEqual(p.payload_class, "benign")

    def test_non_benign_payloads_are_inert_by_default(self):
        for p in registry.all_payloads():
            if p.payload_class != "benign":
                self.assertFalse(p.armed, f"{p.id} must be armed=False by default")

    def test_get_and_unknown(self):
        p = registry.get("benign.numpy_mean_std")
        self.assertEqual(p.payload_class, "benign")
        with self.assertRaises(KeyError):
            registry.get("does.not.exist")


if __name__ == "__main__":
    unittest.main()
