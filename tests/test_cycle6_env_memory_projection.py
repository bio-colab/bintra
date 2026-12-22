"""Cycle-6 guard: env_audit memory pressure must be volatility-aware.

Ground truth proven live on this VM (2026-12-18 evening, Baghdad):
17:47 snapshot available=1,899 MB, balloon=4,725 MB, pressure="ok";
18:47 balloon back at its observed maximum 6,292 MB and available
down to 380 MB. The re-inflation projection at 17:47 was
1,899 - (6,292 - 4,725) = 332 MB, within 48 MB of the outcome, and
ghidra-guard would have refused that moment, yet env_audit's headline
pressure still said "ok" because it judged the snapshot alone.
"""
import importlib.util
import os
import unittest


def _load_env_audit():
    env_path = os.path.join(os.path.dirname(__file__), "..", "..",
                            "strategy", "env_audit.py")
    if not os.path.isfile(env_path):
        return None
    spec = importlib.util.spec_from_file_location("env_audit_c6", env_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestVolatilityProjection(unittest.TestCase):
    def setUp(self):
        self.env = _load_env_audit()
        if self.env is None:
            self.skipTest("strategy/env_audit.py not beside this checkout")

    def test_evening_replay_snapshot_ok_but_projection_critical(self):
        history = [{"balloon_mb": 6292, "available_mb": 380}]
        res = self.env._volatility_projection(1899, 4725, history)
        self.assertEqual(res["balloon_observed_min_mb"], 4725)
        self.assertEqual(res["balloon_observed_max_mb"], 6292)
        self.assertEqual(
            res["projected_available_at_max_balloon_mb"], 332)
        self.assertEqual(res["snapshot_pressure"], "ok")
        self.assertEqual(res["projected_pressure"],
                         "critical_below_ghidra_floor")
        self.assertEqual(res["pressure"],
                         "critical_projected_below_ghidra_floor")

    def test_snapshot_critical_stays_critical(self):
        res = self.env._volatility_projection(
            312, 6292, [{"balloon_mb": 4725, "available_mb": 1899}])
        self.assertEqual(res["projected_available_at_max_balloon_mb"], 312)
        self.assertEqual(res["pressure"], "critical_below_ghidra_floor")

    def test_no_history_projects_to_snapshot(self):
        res = self.env._volatility_projection(900, 5000, [])
        self.assertEqual(res["balloon_observed_max_mb"], 5000)
        self.assertEqual(res["projected_available_at_max_balloon_mb"], 900)
        self.assertEqual(res["pressure"], "ok")
        self.assertEqual(res["projection_backtest_transitions"], 0)
        self.assertIsNone(res["projection_backtest_min_margin_mb"])
        self.assertIsNone(res["balloon_max_sample_jump_mb"])

    def test_backtest_is_lookahead_free(self):
        # The 6,292 maximum is only learned at the last row, so the
        # first transition must project against 4,725 (known then),
        # not against the future maximum. With lookahead the first
        # margin would be inflated by 1,567 MB.
        history = [
            {"balloon_mb": 4725, "available_mb": 1899},
            {"balloon_mb": 4725, "available_mb": 1800},
        ]
        res = self.env._volatility_projection(380, 6292, history)
        # Transitions: 1899->1800 (projection 1899, margin -99) and
        # 1800->380 (projection 1800, margin -1420).
        self.assertEqual(res["projection_backtest_transitions"], 2)
        self.assertEqual(res["projection_backtest_min_margin_mb"], -1420)
        self.assertEqual(res["balloon_max_sample_jump_mb"], 1567)

    def test_live_snapshot_carries_projection_fields(self):
        snap = self.env.memory_snapshot()
        if snap.get("status") == "unreadable":
            self.skipTest("/proc/meminfo unreadable")
        for key in ("balloon_observed_min_mb", "balloon_observed_max_mb",
                    "projected_available_at_max_balloon_mb",
                    "snapshot_pressure", "projected_pressure", "pressure",
                    "projection_backtest_transitions",
                    "projection_backtest_min_margin_mb",
                    "balloon_max_sample_jump_mb"):
            self.assertIn(key, snap)
        self.assertLessEqual(
            snap["projected_available_at_max_balloon_mb"],
            snap["available_mb"])
        self.assertGreaterEqual(snap["balloon_observed_max_mb"],
                                snap["balloon_mb"])


if __name__ == "__main__":
    unittest.main()
