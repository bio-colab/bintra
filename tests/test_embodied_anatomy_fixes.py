"""Guard tests: embodied-anatomy fixes (latency/context/interface)."""
import json, subprocess, sys, os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")

def _run(code):
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=ROOT)

class TestEmbodiedAnatomy(unittest.TestCase):
    def test_binary_engine_import_does_not_load_numpy(self):
        r = _run("import sys; sys.path.insert(0,'src'); import binary_neural_engine; "
                 "print('numpy' in sys.modules)")
        self.assertEqual(r.stdout.strip(), "False", r.stdout + r.stderr)

    def test_windows_intelligence_import_is_lazy(self):
        r = _run("import sys; sys.path.insert(0,'src'); import windows_intelligence; "
                 "print('windows_intelligence.evidence_engine.causality_synthesizer' in sys.modules)")
        self.assertEqual(r.stdout.strip(), "False", r.stdout + r.stderr)

    def test_lazy_facade_resolves_names(self):
        sys.path.insert(0, SRC)
        from windows_intelligence import WindowsOSProfiler, CausalitySynthesizer
        self.assertIsNotNone(WindowsOSProfiler); self.assertIsNotNone(CausalitySynthesizer)

    def test_unknown_command_suggests_and_exits_2(self):
        r = subprocess.run([sys.executable, "-m", "cli", "win-audti"],
                           capture_output=True, text=True, cwd=SRC)
        self.assertEqual(r.returncode, 2)
        self.assertIn("Did you mean", r.stderr); self.assertIn("win-audit", r.stderr)

    def test_capabilities_summary_declares_omission(self):
        r = subprocess.run([sys.executable, "-m", "cli", "capabilities", "--summary"],
                           capture_output=True, text=True, cwd=SRC)
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertTrue(data["descriptions_omitted"])
        self.assertEqual(len(data["tools"]), data["total_tools"])
        self.assertTrue(all("description" not in t for t in data["tools"]))

if __name__ == "__main__":
    unittest.main()
