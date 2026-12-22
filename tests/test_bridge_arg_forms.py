"""Guard: Ghidra bridge must recognize extraction bounds in both arg forms.

Windows mission 2026-12-19: the PC runner passed 'budget_seconds' '60'
'max_functions' '1500' as separate tokens; the bridge only parsed
key=value, so bounds were silently zero, extraction ran unbounded over
4,455 ntdll functions and died on JVM heap exhaustion.
"""
import pathlib
import unittest

BRIDGE = (pathlib.Path(__file__).resolve().parents[1]
          / "ghidra_scripts" / "BintraGhidraBridge.java")


class BridgeArgFormsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = BRIDGE.read_text(encoding="utf-8")

    def test_key_value_form_parsed(self):
        self.assertIn('a.startsWith("budget_seconds=")', self.src)
        self.assertIn('a.startsWith("max_functions=")', self.src)

    def test_pair_form_parsed(self):
        self.assertIn('a.equals("budget_seconds")', self.src)
        self.assertIn('a.equals("max_functions")', self.src)

    def test_bounds_declared_in_log(self):
        self.assertIn("Extraction bounds: budget_seconds=", self.src)
        self.assertIn("UNBOUNDED: no bounds recognized", self.src)


if __name__ == "__main__":
    unittest.main()


class ScaledMaxmemWindowsTest(unittest.TestCase):
    def test_windows_available_memory_branch_exists(self):
        src = (pathlib.Path(__file__).resolve().parents[1]
               / "src" / "ghidra_headless_runner.py").read_text(encoding="utf-8")
        self.assertIn("GlobalMemoryStatusEx", src)
        self.assertIn("ullAvailPhys", src)

    def test_heap_floor_and_cap(self):
        import sys
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
        from ghidra_headless_runner import scaled_maxmem
        value = scaled_maxmem(__file__)
        self.assertTrue(value.endswith("M"))
        mb = int(value[:-1])
        self.assertGreaterEqual(mb, 2048)
        self.assertLessEqual(mb, 4096)
