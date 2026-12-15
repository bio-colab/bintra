import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = str(Path(__file__).resolve().parents[1] / "src")
sys.path.insert(0, SRC)

from binary_neural_engine import HybridBinaryDissector, ContinuousDeobfuscator, SensoryCortex
from mcp_server import BintraMcpServer
from python_intelligence import FrozenPythonDetector


class TestReportIntegrity(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.target = Path(folder.name) / "sample.bin"
        self.target.write_bytes(b"Reference to python312.dll only.")

    def cli(self, *args):
        proc = subprocess.run([sys.executable, "-m", "cli", "triage", "--file", str(self.target), *args],
                              capture_output=True, timeout=45, env={**os.environ, "PYTHONPATH": SRC})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)

    def test_python_markers(self):
        for marker in (b"python312.dll", b"__pyx_", b"PyInit_"):
            self.assertFalse(FrozenPythonDetector.scan_bytes(marker)["is_frozen_python"])
        for prefix in (b"", b"MZ" + bytes(80) + b"PYZ\x00"):
            self.target.write_bytes(prefix + b"python312.dll")
            report = HybridBinaryDissector.scan_for_embedded_logic(str(self.target))
            self.assertEqual(report["frozen_python_detected"], bool(prefix))
            self.assertFalse(report["is_hybrid_binary"])
            self.assertEqual(report["findings"], [])
            self.assertIn("CPYTHON_RUNTIME", report["frozen_python_toolchains"])

    def test_no_ai_inference_from_runtime(self):
        d = self.cli()
        self.assertNotIn("EMBEDDED_AI_ASSET", json.dumps(d["evidence_graph"]))
        self.assertNotIn("bintra_wsp_audit", d["summary"]["recommended_next_steps"])
        self.assertNotIn("EMBEDDED_NEURAL_INFERENCE_LOGIC_PRESENT", d["summary"]["heuristic_indicators"])

    def test_source_dependency(self):
        self.target = self.target.with_suffix(".py")
        self.target.write_text("import numpy\n")
        d = self.cli()
        self.assertNotIn("EMBEDDED_AI_ASSET", json.dumps(d["evidence_graph"]))
        self.assertNotIn("bintra_wsp_audit", d["summary"]["recommended_next_steps"])
        self.assertEqual(d["artifacts"]["embedded_ai_scan"]["framework_imports"][0]["identifier"], "numpy")

    def test_mixed_input(self):
        self.target.write_bytes(b"\x08\0\0\0TFL3\x04\0\0\0python312.dll")
        r = HybridBinaryDissector.scan_for_embedded_logic(str(self.target))
        self.assertEqual([f["identifier"] for f in r["findings"]], ["TFL3"])
        self.assertEqual(r["embedded_logic_assets_count"], 1)

    def test_mcp_summary(self):
        s = BintraMcpServer()
        def call(**options):
            r = s.handle_tools_call({"name": "bintra_sensory_audit", "arguments": {"code_hex": "90c3", **options}})
            self.assertFalse(r["isError"])
            return json.loads(r["content"][0]["text"])
        full = call()
        for mode in ({"compact": True}, {"summary_only": True}, {"summary_only": True, "compact": True}):
            d = call(**mode)
            self.assertEqual(d["score_semantics"], full["score_semantics"])
            self.assertEqual(len(d["senses"]), 10)
            for key, item in d["senses"].items():
                self.assertTrue(item["telemetry"], key)
                self.assertEqual(item["efficiency_score"], full["senses"][key]["efficiency_score"])
            self.assertLess(len(json.dumps(d)), len(json.dumps(full)))

    def test_cli_summary(self):
        full = self.cli()
        small = self.cli("--summary-only")
        for key in ("summary", "stage_statuses", "failed_stages", "target_sha256", "status"):
            self.assertEqual(small[key], full[key])
        self.assertNotIn("nodes", small["evidence_graph"])
        self.assertLess(len(json.dumps(small)), len(json.dumps(full)))

    def test_empty_direct(self):
        self.target.write_bytes(b"")
        report = SensoryCortex.evaluate_all_senses(file_path=str(self.target))
        self.assertEqual(report["active_senses_count"], 0)
        self.assertIsNone(report["overall_sensory_efficiency"])
        self.assertEqual(report["senses"], {})

    def test_summary_schema(self):
        server = BintraMcpServer()
        tools = {t["name"]: t["inputSchema"] for t in server.handle_tools_list({})["tools"]}
        for name in ("bintra_sensory_audit", "bintra_triage_binary"):
            self.assertEqual(tools[name]["properties"]["summary_only"]["type"], "boolean")
            with self.assertRaises(ValueError):
                server._validate_tool_arguments(name, {"file_path": str(self.target), "summary_only": "false"})

    def test_empty(self):
        self.target.write_bytes(b"")
        d = self.cli()
        self.assertNotIn("0.958", json.dumps(d["summary"]))
        self.assertEqual(d["stage_statuses"]["sensory_perception"]["status"], "skipped")

    def test_shared_pe_results(self):
        from test_orchestration_capabilities import _build_minimal_pe
        from analysis_orchestrator import BinaryTriageOrchestrator
        from binary_neural_engine import BinaryFormatInspector
        from windows_intelligence.evidence_engine.binary_slack_inspector import BinarySlackInspector
        from security import ExecutionGuard
        target = str(self.target.resolve())
        _build_minimal_pe(target)
        with ExecutionGuard.scoped_session(target_binary_path=target):
            direct = ContinuousDeobfuscator.analyze_file(target)
            slack = BinarySlackInspector.inspect_file(target)
            with patch.object(BinaryFormatInspector, "inspect", wraps=BinaryFormatInspector.inspect) as inspect, \
                    patch.object(BinarySlackInspector, "inspect_pe_file", wraps=BinarySlackInspector.inspect_pe_file) as scan:
                d = BinaryTriageOrchestrator.triage_binary(target)
                self.assertEqual(d["artifacts"]["deobfuscation"], direct)
                self.assertEqual(d["artifacts"]["slack_and_overlay"], slack)
                self.assertEqual((inspect.call_count, scan.call_count), (1, 1))

    def test_skip_matrix(self):
        from analysis_orchestrator import BinaryTriageOrchestrator
        from security import ExecutionGuard
        for hybrid, deob in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(hybrid=hybrid, deob=deob), ExecutionGuard.scoped_session(target_binary_path=str(self.target)), \
                    patch.object(HybridBinaryDissector, "scan_for_embedded_logic", wraps=HybridBinaryDissector.scan_for_embedded_logic) as scan, \
                    patch.object(ContinuousDeobfuscator, "deobfuscate_cfg", wraps=ContinuousDeobfuscator.deobfuscate_cfg) as cfg:
                d = BinaryTriageOrchestrator.triage_binary(str(self.target), include_deobfuscation=deob, include_hybrid_scan=hybrid)
                self.assertEqual(scan.call_count, int(hybrid))
                self.assertEqual(bool(cfg.call_count), deob)
                smell = d["artifacts"]["sensory_perception"]["senses"]["exploratory_smell"]["telemetry"]
                self.assertEqual(smell["embedded_ai_assets_sniffed"], 0 if hybrid else None)
                self.assertEqual(smell["opaque_predicates_sniffed"] is not None, deob)


    def test_restart_manager_results(self):
        from windows_intelligence.process_intelligence import FileUsageInspector
        from unittest.mock import Mock
        from security import ExecutionGuard
        for code, count, second, expected in [(5, 0, 0, "error"), (234, 1, 5, "error"),
                                               (234, 1, 234, "error"), (0, 0, 0, "success"), (234, 1, 0, "success")]:
            def query(handle, needed, returned, buffer, reasons):
                needed._obj.value = count
                if buffer is None:
                    return code
                returned._obj.value = count
                buffer._obj[0].Process.dwProcessId = 123
                return second

            api = Mock()
            api.RmStartSession.return_value = api.RmRegisterResources.return_value = 0
            api.RmGetList.side_effect = query
            with self.subTest(code=code, second=second), ExecutionGuard.scoped_session(target_binary_path=str(self.target)), \
                    patch.object(FileUsageInspector, "_get_restart_manager", return_value=api):
                d = FileUsageInspector.inspect_file_locks(str(self.target))
                api.RmEndSession.assert_called_once()
                self.assertEqual(d["status"], expected)
                if expected == "error":
                    self.assertNotIn("is_locked", d)
                    self.assertEqual(d["win32_error"], second or code)
                else:
                    self.assertEqual(d["is_locked"], bool(count))
                    if count:
                        self.assertEqual(d["locking_processes"][0]["process_id"], 123)

