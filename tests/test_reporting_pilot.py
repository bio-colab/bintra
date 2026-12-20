"""Exercise both adapters with identical inputs, including offline capture fixtures."""
import contextlib
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from bintra_reporting import contract
from bintra_cli.commands import forensics, host, runtime
from mcp_server import BintraMcpServer
from security import ExecutionGuard


@patch.dict(os.environ, {"BINTRA_REPORT_VERSION": "1", "BINTRA_REPORT_GROUPS": "pilot", "BINTRA_TOKEN_TELEMETRY": "0",
                         "BINTRA_COMPACT_OUTPUT": "0"})
class PilotTests(unittest.TestCase):
    def compare(self, command, handler, argv, args):
        server = BintraMcpServer()
        name = contract.COMMANDS[command]
        schema = next(t["outputSchema"] for t in server.handle_tools_list({"profile": "all"})["tools"]
                      if t["name"] == name)
        response = server.handle_tools_call({"name": name, "arguments": args})
        actual = response["structuredContent"]
        self.assertEqual(actual, json.loads(response["content"][0]["text"]))
        self.assertEqual(response["isError"], actual["execution"] in ("failed", "denied"))
        with patch.object(sys, "argv", ["bintra", command, *argv]), contextlib.redirect_stdout(io.StringIO()) as stream:
            with ExecutionGuard.scoped_session(target_binary_path=__file__):
                handler(command)
        cli = json.loads(stream.getvalue())
        for key in schema["required"]:
            self.assertEqual(cli[key], actual[key], key)
        try:
            from jsonschema import validate
        except ImportError:
            pass
        else:
            validate(actual, schema)
        return actual

    def test_compare_inputs(self):
        for path, expected in [(__file__, "completed"), (__file__ + ".absent.py", "failed")]:
            with self.subTest(path=path):
                result = self.compare("diff-binaries", forensics.cmd_diff_binaries,
                                      ["--baseline", path, "--target", path],
                                      {"baseline_path": path, "target_path": path})
                self.assertEqual(result["execution"], expected)
                self.assertIs(result["data"]["identical_bytes"], True if expected == "completed" else None)

    def test_managed(self):
        raw = {"status": "success", "managed": {"references": []}}
        with patch.object(host.WindowsDependencyResolver, "audit_dependencies", return_value=raw):
            result = self.compare("resolve-deps", host.cmd_resolve_deps, ["--file", __file__], {"file_path": __file__})
        self.assertEqual(result["coverage"], "partial")
        self.assertEqual(result["issues"][0]["code"], "managed_binding_unverified")

    def test_capture(self):
        session = runtime.EtwLiveCaptureSession
        with patch.object(session, "start_session", return_value={"status": "non_elevated"}), \
             patch.object(session, "stop_session", return_value={"status": "stopped"}), \
             patch.object(session, "get_timeline", return_value=[]), \
             patch.object(runtime.EtwTimelineCorrelator, "correlate_crash_timeline",
                          side_effect=lambda _: {"event_sources": {"toolhelp_module_baseline": 3}}):
            result = self.compare("etw-capture", runtime.cmd_etw_capture, ["--duration", "0.1"],
                                  {"duration_seconds": 0.1})
        self.assertEqual(result["coverage"], "partial")
        self.assertEqual(result["evidence"], [{"source": "toolhelp_module_baseline", "kind": "observed"}])

    def test_triage(self):
        from analysis_orchestrator import BinaryTriageOrchestrator
        raw = {"status": "partial_success", "stage_statuses": {"sample": {"status": "partial"}},
               "artifacts": {"sample": {"format": "PE", "details": [1, 2]}}}
        with patch.object(BinaryTriageOrchestrator, "triage_binary", return_value=raw):
            result = self.compare("triage", forensics.cmd_triage, ["--file", __file__, "--summary-only"],
                                  {"file_path": __file__, "summary_only": True})
        self.assertEqual(result["coverage"], "partial")
        self.assertEqual(result["view"]["omissions"][0]["path"], "/data/artifacts/sample/details")

    def test_default_and_error(self):
        with patch.dict(os.environ, {"BINTRA_REPORT_VERSION": ""}):
            legacy = BintraMcpServer()
            raw = {"status": "ok"}
            self.assertIs(contract.cli_result("triage", raw), raw)
        self.assertFalse(legacy.report_tools)
        server = BintraMcpServer()
        self.assertEqual(len(server.report_tools), 4)
        response = server.handle_tools_call({"name": "bintra_binary_diff", "arguments": {}})
        self.assertTrue(response["isError"])
        self.assertEqual(response["structuredContent"]["execution"], "failed")

    def test_evidence_boundaries(self):
        for tool, raw, expected in [
            ("bintra_resolve_dependencies", {}, ("failed", "none")),
            ("bintra_binary_diff", {"similarity_scope": "PE_STRUCTURE_ONLY", "pe_semantic_similarity": None}, ("completed", "partial")),
            ("bintra_etw_capture", {"session_info": {"status": "error"}}, ("failed", "none")),
            ("bintra_etw_capture", {"event_sources": {"etw_native": 1}}, ("completed", "complete")),
            ("bintra_triage_binary", {"stage_statuses": {"sample": {"status": "skipped"}}}, ("skipped", "none")),
            ("bintra_triage_binary", {"dry_run": True}, ("skipped", "none")),
            ("bintra_resolve_dependencies", {"decision": "DENY"}, ("denied", "none")),
        ]:
            with self.subTest(raw=raw):
                result = contract.report(tool, raw)
                self.assertEqual((result["execution"], result["coverage"]), expected)
