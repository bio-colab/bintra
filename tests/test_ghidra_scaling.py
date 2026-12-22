# -*- coding: utf-8 -*-
"""Size-scaled Ghidra headless timeout and JVM heap (strategy phase 1)."""
import os
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


class TestGhidraScaling(unittest.TestCase):
    def _file_of_size(self, size):
        fd, path = tempfile.mkstemp(prefix="bintra-scale-")
        os.ftruncate(fd, size)
        os.close(fd)
        self.addCleanup(os.remove, path)
        return path

    def test_timeout_scales_with_size(self):
        from ghidra_headless_runner import scaled_timeout
        self.assertEqual(scaled_timeout(self._file_of_size(16 * 1024)), 120)
        self.assertEqual(scaled_timeout(self._file_of_size(8 * 1024 * 1024)), 600)
        self.assertEqual(scaled_timeout(self._file_of_size(64 * 1024 * 1024)), 1800)

    def test_timeout_missing_file_is_base(self):
        from ghidra_headless_runner import scaled_timeout
        self.assertEqual(scaled_timeout("/nonexistent/binary"), 120)

    def test_maxmem_bounded(self):
        from ghidra_headless_runner import scaled_maxmem
        value = scaled_maxmem(self._file_of_size(1024))
        self.assertRegex(value, r"^\d+M$|^\d+G$")
        if value.endswith("M"):
            self.assertGreaterEqual(int(value[:-1]), 1024)
            self.assertLessEqual(int(value[:-1]), 4096)


if __name__ == "__main__":
    unittest.main()


class TestBridgeMetricsPartial(unittest.TestCase):
    def test_partial_extraction_parsed(self):
        from ghidra_headless_runner import GhidraHeadlessRunner
        out = ("[Bintra] Extracted High P-Code & Full CFG for 500 / 7279 functions.\n"
               "[Bintra] Extraction Partial: budget reached, coverage 500 of 7279 functions.\n")
        m = GhidraHeadlessRunner.parse_bridge_metrics(out)
        self.assertEqual(m["analyzed_functions_count"], 500)
        self.assertEqual(m["total_functions_count"], 7279)
        self.assertTrue(m["extraction_partial"])
