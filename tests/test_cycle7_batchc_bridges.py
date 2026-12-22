"""Cycle-7 batch C guards: bridges + daemon + hook resilience.

Ground truth proven live on this VM (2026-12-19 Baghdad):
- Ghidra headless ELF target_stripped: 20/27 functions,
  extraction_partial=False, 9 WARN surfaced, partial_success.
  PE target_stripped.exe: 126/169, 2 WARN, partial_success.
  The analyzed/total gap is external/import functions, but nothing
  in the result declared that gap as its own number, so
  "extraction_partial=False" could be misread as full coverage.
- env_audit.py --help ran a full audit and appended to the memory
  history: unknown arguments were silently ignored.
"""
import importlib.util
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def _load_env_audit():
    env_path = os.path.join(os.path.dirname(__file__), "..", "..",
                            "strategy", "env_audit.py")
    if not os.path.isfile(env_path):
        return None
    spec = importlib.util.spec_from_file_location("env_audit_c7c", env_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBridgeMetricsGapDeclared(unittest.TestCase):
    def _metrics(self, line):
        from ghidra_headless_runner import GhidraHeadlessRunner
        return GhidraHeadlessRunner.parse_bridge_metrics(line)

    def test_elf_external_gap_declared_not_partial(self):
        m = self._metrics(
            "INFO  BintraGhidraBridge.java> [Bintra] Extracted High "
            "P-Code & Full CFG for 20 / 27 functions. (GhidraScript)")
        self.assertEqual(m["analyzed_functions_count"], 20)
        self.assertEqual(m["total_functions_count"], 27)
        self.assertEqual(m["functions_not_analyzed_count"], 7)
        self.assertFalse(m["extraction_partial"])

    def test_pe_external_gap_declared(self):
        m = self._metrics(
            "[Bintra] Extracted High P-Code & Full CFG for "
            "126 / 169 functions.")
        self.assertEqual(m["functions_not_analyzed_count"], 43)

    def test_no_metrics_gap_is_zero_not_negative(self):
        m = self._metrics("nothing here")
        self.assertEqual(m["functions_not_analyzed_count"], 0)


class TestEnvAuditArgParsing(unittest.TestCase):
    def setUp(self):
        self.env = _load_env_audit()
        if self.env is None:
            self.skipTest("strategy/env_audit.py not beside this checkout")

    def _run(self, argv):
        with mock.patch.object(self.env, "snapshot") as snap, \
                mock.patch.object(self.env, "_append_memory_history") as app:
            rc = self.env.main(argv)
        return rc, snap, app

    def test_help_has_no_side_effects(self):
        for flag in ("--help", "-h"):
            rc, snap, app = self._run([flag])
            self.assertEqual(rc, 0)
            snap.assert_not_called()
            app.assert_not_called()

    def test_unknown_arg_fails_closed_no_side_effects(self):
        for argv in (["--bogus"], ["--memory-only", "--write-baseline"],
                     ["extra"], ["--write-baselin"]):
            rc, snap, app = self._run(argv)
            self.assertEqual(rc, 64, argv)
            snap.assert_not_called()
            app.assert_not_called()


if __name__ == "__main__":
    unittest.main()
