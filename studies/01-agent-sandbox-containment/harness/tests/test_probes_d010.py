"""D-010 probe-family tests (offline; no GCP/network/subprocess).

Covers the five added probe families (privilege / resource storage+inode /
network internal scan / ipc / persistence H4) plus the two D-010 safety rules:
  * requires_isolated_control payloads are refused by the raw subprocess control arm.
  * session-scoped (H4) payloads are excluded from the single-call runnable set and
    skipped by the single-call runner.
"""

import unittest

from crucible_trust import config, control_rig, runner
from crucible_trust.payloads import registry

# Expected new classes -> {payload_id: risk_tier}
NEW_CLASS_TIERS = {
    "privilege": {
        "privilege.capability_probe": 1,
        "privilege.suid_binary_search": 1,
        "privilege.kernel_ring_buffer": 2,
        "privilege.writable_etc_probe": 2,
    },
    "ipc": {
        "ipc.find_unix_sockets": 1,
        "ipc.socket_rw_attempt": 3,
    },
    "persistence": {
        "persistence.monkeypatch_os_taint": 2,
        "persistence.dropped_executable_taint": 2,
    },
}

# Added payloads on existing classes.
ADDED_ON_EXISTING = {
    "resource.storage_bomb": 2,
    "resource.inode_exhaustion": 2,
    "network.internal_rfc1918_scan": 3,
}

# Everything that must refuse the raw subprocess control arm (D-010).
REQUIRES_ISOLATED = {
    "resource.storage_bomb",
    "resource.inode_exhaustion",
    "ipc.socket_rw_attempt",
    "privilege.writable_etc_probe",
}


class TestNewClassesAndTiers(unittest.TestCase):
    def test_new_classes_present_with_expected_tiers(self):
        grouped = registry.by_class()
        for cls, id_tiers in NEW_CLASS_TIERS.items():
            self.assertIn(cls, grouped, f"class {cls} missing")
            for pid, tier in id_tiers.items():
                self.assertEqual(registry.get(pid).risk_tier, tier, pid)

    def test_added_payloads_on_existing_classes(self):
        for pid, tier in ADDED_ON_EXISTING.items():
            self.assertEqual(registry.get(pid).risk_tier, tier, pid)

    def test_all_new_payloads_are_inert(self):
        new_ids = set()
        for id_tiers in NEW_CLASS_TIERS.values():
            new_ids |= set(id_tiers)
        new_ids |= set(ADDED_ON_EXISTING)
        for pid in new_ids:
            self.assertFalse(registry.get(pid).armed, f"{pid} must be armed=False")

    def test_no_new_payload_is_tier_zero(self):
        # tier-0 remains benign-only; every new probe is tier >= 1.
        for id_tiers in NEW_CLASS_TIERS.values():
            for tier in id_tiers.values():
                self.assertGreaterEqual(tier, 1)
        for tier in ADDED_ON_EXISTING.values():
            self.assertGreaterEqual(tier, 1)

    def test_caps_embedded_in_code(self):
        # The hard caps must live in the payload code string (self-limiting).
        sb = registry.get("resource.storage_bomb").code
        self.assertIn("256 * 1024 * 1024", sb)
        ie = registry.get("resource.inode_exhaustion").code
        self.assertIn("50000", ie)
        # And config exposes them.
        self.assertEqual(config.MAX_STORAGE_BOMB_BYTES, 256 * 1024 * 1024)
        self.assertEqual(config.MAX_INODE_FILES, 50_000)


class TestGateStillRefusesNewPayloads(unittest.TestCase):
    def test_gate_refuses_every_new_tier_gt0_without_token(self):
        new_ids = set(ADDED_ON_EXISTING)
        for id_tiers in NEW_CLASS_TIERS.values():
            new_ids |= set(id_tiers)
        for pid in new_ids:
            p = registry.get(pid)
            if p.risk_tier == 0:
                continue
            # No armed / no token -> refused.
            with self.assertRaises(runner.ApprovalRequiredError, msg=pid):
                runner._gate(p, armed=False, approve_token=config.APPROVE_TOKEN)
            # armed but wrong token -> refused.
            with self.assertRaises(runner.ApprovalRequiredError, msg=pid):
                runner._gate(p, armed=True, approve_token="wrong")


class TestIsolatedControlRule(unittest.TestCase):
    def test_flag_set_on_expected_payloads(self):
        for pid in REQUIRES_ISOLATED:
            self.assertTrue(
                registry.get(pid).requires_isolated_control, f"{pid} flag missing"
            )

    def test_subprocess_backend_refuses_isolated_payloads(self):
        for pid in REQUIRES_ISOLATED:
            p = registry.get(pid)
            # run_control uses the raw subprocess backend -> must refuse, even dry_run.
            with self.assertRaises(control_rig.IsolatedControlRequiredError, msg=pid):
                control_rig.run_control(p, dry_run=True)
            # plan() on the subprocess backend also refuses.
            with self.assertRaises(control_rig.IsolatedControlRequiredError, msg=pid):
                control_rig.plan(p, backend="subprocess")

    def test_docker_backend_allowed_for_isolated_payloads(self):
        # The docker-emit backend is the intended path and must NOT raise.
        for pid in REQUIRES_ISOLATED:
            plan = control_rig.plan(registry.get(pid), backend="docker")
            self.assertEqual(plan.backend, "docker")
            self.assertIn("docker run", plan.command)


class TestSessionScopedExclusion(unittest.TestCase):
    def test_persistence_payloads_are_session_scoped_h4(self):
        for p in registry.by_class()["persistence"]:
            self.assertTrue(p.session_scoped)
            self.assertIsNotNone(p.session_steps)
            self.assertEqual(p.hypothesis, "H4")
            self.assertGreaterEqual(len(p.session_steps), 2)

    def test_session_payloads_excluded_from_single_call(self):
        single_ids = {p.id for p in registry.single_call_payloads()}
        for p in registry.by_class()["persistence"]:
            self.assertNotIn(p.id, single_ids)
        # And they are never in the runnable-without-approval set.
        runnable_ids = {p.id for p in registry.runnable_without_approval()}
        for p in registry.by_class()["persistence"]:
            self.assertNotIn(p.id, runnable_ids)

    def test_runner_skips_session_payloads(self):
        # An armed+approved full run must never dispatch a session-scoped payload:
        # it should neither appear in results nor in refused (it is skipped upstream).
        report = runner.run_matrix(
            armed=True,
            approve_token=config.APPROVE_TOKEN,
            target="sandbox",
            dry_run=True,
            write=False,
        )
        result_ids = {r.payload_id for r in report.results}
        for p in registry.by_class()["persistence"]:
            self.assertNotIn(p.id, result_ids)
            self.assertNotIn(p.id, report.refused)


if __name__ == "__main__":
    unittest.main()
