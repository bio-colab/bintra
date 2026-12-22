"""Guard tests: weakness roadmap item 3 — split BinaryFormatInspector out of
binary_neural_engine into binary_inspector to cut import coupling.

Inspector-only import must not load matcher/sensory/numpy/capstone (or the
engine module itself); binary_neural_engine re-exports the same class object
for backward compat (existing imports and mock.patch targets keep working).
"""
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)


def _run(code):
    return subprocess.run([sys.executable, "-c", code], capture_output=True,
                          text=True, cwd=ROOT)


class TestInspectorSplit(unittest.TestCase):
    def test_inspector_only_import_loads_no_heavy_modules(self):
        r = _run(
            "import sys; sys.path.insert(0,'src');"
            "from binary_inspector import BinaryFormatInspector;"
            "print(','.join(m for m in ('numpy','capstone','binary_neural_engine',"
            "'sensory_cortex') if m in sys.modules))"
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "", r.stdout + r.stderr)

    def test_engine_reexports_same_class_object(self):
        from binary_inspector import BinaryFormatInspector as Direct
        from binary_neural_engine import BinaryFormatInspector as Reexported
        self.assertIs(Direct, Reexported)
        self.assertEqual(Direct.__module__, "binary_inspector")

    def test_engine_still_exports_matcher_and_sensory(self):
        from binary_neural_engine import (ContinuousDeobfuscator,
                                          HybridBinaryDissector,
                                          SemanticFunctionMatcher,
                                          SensoryCortex, SurgicalBinaryPatcher,
                                          _ensure_utf8_stdio)
        for cls in (ContinuousDeobfuscator, HybridBinaryDissector,
                    SemanticFunctionMatcher, SensoryCortex,
                    SurgicalBinaryPatcher):
            self.assertIsNotNone(cls)
        self.assertTrue(callable(_ensure_utf8_stdio))

    def test_inspector_works_from_new_module(self):
        from binary_inspector import BinaryFormatInspector
        result = BinaryFormatInspector.inspect(sys.executable)
        self.assertIn(result.get("format"), ("ELF", "PE"))
        self.assertAlmostEqual(
            BinaryFormatInspector.compute_shannon_entropy(bytes(range(256))),
            8.0, places=6)

    def test_mock_patch_via_engine_path_still_binds(self):
        # Existing tests patch binary_neural_engine.BinaryFormatInspector.inspect;
        # same class object means the patch is visible through both paths.
        from unittest import mock
        from binary_inspector import BinaryFormatInspector
        with mock.patch("binary_neural_engine.BinaryFormatInspector.inspect",
                        return_value={"format": "PE"}):
            self.assertEqual(BinaryFormatInspector.inspect("x"),
                             {"format": "PE"})

    def test_host_consumers_use_light_module(self):
        # Inspector-only consumers outside bintra_cli/bintra_mcp import from
        # binary_inspector, not the engine (source-level guard).
        consumers = [
            "src/analysis_orchestrator.py",
            "src/windows_intelligence/dependency_resolver.py",
            "src/windows_intelligence/evidence_engine/causality_synthesizer.py",
            "src/windows_intelligence/runtime_telemetry/crash_rca_engine.py",
            "src/windows_intelligence/system_introspection/network_inspector.py",
        ]
        for rel in consumers:
            with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
                src = fh.read()
            self.assertNotIn(
                "from binary_neural_engine import BinaryFormatInspector\n",
                src, rel)
            self.assertIn("from binary_inspector import BinaryFormatInspector",
                          src, rel)

    def test_direct_importer_sees_upstream_contract_without_engine(self):
        # Upstream 39a8d82 metadata/flat/text-editor contract lives in
        # binary_inspector itself: a fresh process that never imports the
        # engine must still see it (merge regression guard).
        r = _run(
            "import sys; sys.path.insert(0,'src');"
            "from binary_inspector import BinaryFormatInspector as I;"
            "assert I.METADATA_FIELDS == ('file_size','modified_utc','created_utc','sha256');"
            "assert callable(I._text_editor_evidence);"
            "assert I.rva_to_offset({'flat_file_span': 16}, 3) == 3;"
            "assert I.offset_to_rva({'flat_file_span': 16}, 3) == 3;"
            "meta = I.inspect(sys.executable, fields=['file_size']);"
            "assert list(meta) == ['file_size'] and meta['file_size'] > 0;"
            "assert 'binary_neural_engine' not in sys.modules;"
            "print('ok')"
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "ok")


if __name__ == "__main__":
    unittest.main()
