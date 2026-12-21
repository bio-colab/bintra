"""Phase-3 piece-A guard: D:\\Muse workshop health in env_audit.

Ground truth proven live 2026-12-19 (Baghdad): health.ps1 via the
bridge returned free_ram_mb=4166, d_free_gb=39.5, battery_pct=100 in
~3.3s. The PC powers off often, so unreachable must be a declared
state that never touches the drift verdict, exit code, or baseline;
wake only on the down-streak crossing (alive -> 12 consecutive
hourly unreachable) or D: free below 5 GB, never on off/on cycling.
"""
import importlib.util
import json
import os
import stat
import tempfile
import unittest


def _load_env_audit():
    env_path = os.path.join(os.path.dirname(__file__), "..", "..",
                            "strategy", "env_audit.py")
    if not os.path.isfile(env_path):
        return None
    spec = importlib.util.spec_from_file_location("env_audit_p3", env_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestWorkshopAlert(unittest.TestCase):
    def setUp(self):
        self.env = _load_env_audit()
        if self.env is None:
            self.skipTest("strategy/env_audit.py not beside this checkout")

    def test_alive_healthy_no_alert(self):
        streak, alert = self.env._workshop_alert(
            {"state": "alive", "d_free_gb": 39.5},
            [{"state": "unreachable"}] * 20)
        self.assertEqual((streak, alert), (0, None))

    def test_d_free_critical_alerts(self):
        streak, alert = self.env._workshop_alert(
            {"state": "alive", "d_free_gb": 4.9}, [])
        self.assertEqual(streak, 0)
        self.assertEqual(alert["kind"], "d_free_critical")

    def test_short_off_cycle_silent(self):
        history = [{"state": "alive"}] + [{"state": "unreachable"}] * 5
        streak, alert = self.env._workshop_alert(
            {"state": "unreachable"}, history)
        self.assertEqual(streak, 6)
        self.assertIsNone(alert)

    def test_down_streak_crossing_alerts_once(self):
        n = self.env.WORKSHOP_DOWN_ALERT_STREAK
        history = [{"state": "alive"}] + [{"state": "unreachable"}] * (n - 1)
        streak, alert = self.env._workshop_alert(
            {"state": "unreachable"}, history)
        self.assertEqual(streak, n)
        self.assertEqual(alert["kind"], "down_streak")
        # One hour later: still down, but no repeat wake.
        streak, alert = self.env._workshop_alert(
            {"state": "unreachable"},
            history + [{"state": "unreachable"}])
        self.assertEqual(streak, n + 1)
        self.assertIsNone(alert)

    def test_never_alive_no_alert(self):
        history = [{"state": "unreachable"}] * 30
        streak, alert = self.env._workshop_alert(
            {"state": "unreachable"}, history)
        self.assertEqual(streak, 31)
        self.assertIsNone(alert)


class TestWorkshopProbe(unittest.TestCase):
    def setUp(self):
        self.env = _load_env_audit()
        if self.env is None:
            self.skipTest("strategy/env_audit.py not beside this checkout")
        self._bridge = self.env.WORKSHOP_BRIDGE
        self._timeout = self.env.WORKSHOP_TIMEOUT_S

    def tearDown(self):
        self.env.WORKSHOP_BRIDGE = self._bridge
        self.env.WORKSHOP_TIMEOUT_S = self._timeout

    def _fake_bridge(self, body):
        fd, path = tempfile.mkstemp(suffix=".sh")
        with os.fdopen(fd, "w") as f:
            f.write("#!/bin/sh\n" + body + "\n")
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
        self.addCleanup(os.unlink, path)
        return path

    def test_alive_fake_bridge_parsed(self):
        self.env.WORKSHOP_BRIDGE = self._fake_bridge(
            "echo '{\"host\":\"X\",\"d_free_gb\":39.5,"
            "\"free_ram_mb\":4166}'")
        snap = self.env.workshop_snapshot(history_rows=[])
        self.assertEqual(snap["state"], "alive")
        self.assertEqual(snap["free_ram_mb"], 4166)
        self.assertIsNone(snap["alert"])

    def test_dead_bridge_declared_unreachable(self):
        self.env.WORKSHOP_BRIDGE = "/nonexistent/eylias-pc"
        snap = self.env.workshop_snapshot(
            history_rows=[{"state": "alive"}])
        self.assertEqual(snap["state"], "unreachable")
        self.assertIn("bridge_unavailable", snap["reason"])
        self.assertEqual(snap["consecutive_down"], 1)
        self.assertIsNone(snap["alert"])

    def test_timeout_declared_unreachable(self):
        self.env.WORKSHOP_BRIDGE = self._fake_bridge("sleep 5")
        self.env.WORKSHOP_TIMEOUT_S = 0.3
        snap = self.env.workshop_snapshot(history_rows=[])
        self.assertEqual(snap["state"], "unreachable")
        self.assertIn("timeout_after_", snap["reason"])

    def test_garbage_output_unreachable_not_alive(self):
        self.env.WORKSHOP_BRIDGE = self._fake_bridge("echo not-json")
        snap = self.env.workshop_snapshot(history_rows=[])
        self.assertEqual(snap["state"], "unreachable")

    def test_workshop_only_exit_zero_when_unreachable(self):
        self.env.WORKSHOP_BRIDGE = "/nonexistent/eylias-pc"
        self.assertEqual(self.env.main(["--workshop-only"]), 0)

    def test_history_append_roundtrip(self):
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        self.addCleanup(os.unlink, path)
        old = self.env.WORKSHOP_HISTORY
        self.env.WORKSHOP_HISTORY = path
        try:
            self.env._append_workshop_history(
                {"state": "alive", "free_ram_mb": 4166})
            rows = self.env._read_memory_history(path)
        finally:
            self.env.WORKSHOP_HISTORY = old
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["state"], "alive")
        self.assertIn("ts_utc", rows[0])


if __name__ == "__main__":
    unittest.main()
