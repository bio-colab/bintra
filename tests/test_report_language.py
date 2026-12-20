"""Controlled statements preserve the limits of the underlying evidence."""
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from bintra_reporting import contract
from bintra_cli import delivery as language
from mcp_server import BintraMcpServer


@patch.dict(os.environ, {"BINTRA_REPORT_VERSION": "1", "BINTRA_REPORT_GROUPS": "all",
                         "BINTRA_REPORT_LANGUAGE": "ar"})
class LanguageTests(unittest.TestCase):
    def test_machine_paths_never_load_delivery_templates(self):
        source = Path(__file__).resolve().parents[1] / "src"
        script = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
from bintra_reporting import contract
from bintra_cli.commands import forensics
from mcp_server import BintraMcpServer
server = BintraMcpServer()
results = []
for lang in ("ar", "en", "unused"):
    os.environ["BINTRA_REPORT_LANGUAGE"] = lang
    raw = {"status": "partial_success", "message": "raw diagnostic"}
    result = server._format_tool_result("bintra_inspect_binary", {}, raw)
    data = result["structuredContent"]
    assert "statements" not in data
    assert data["data"] == raw
    assert json.loads(contract.render("inspect", raw)) == data
    results.append(data)
assert results[0] == results[1] == results[2]
assert "bintra_cli.delivery" not in sys.modules
"""
        subprocess.run([sys.executable, "-B", "-c", script, str(source)], check=True, timeout=30)

    def test_vocabulary(self):
        self.assertEqual(set(contract.ISSUES), set(language.ISSUES))
        self.assertEqual(set(contract.EXECUTION), set(language.EXECUTION))
        self.assertEqual(set(contract.COVERAGE), set(language.COVERAGE))
        for table in (language.EXECUTION, language.COVERAGE, language.ISSUES,
                      language.OBSERVATIONS, language.LIMITS):
            for key, (en, ar) in table.items():
                self.assertTrue(key)
                self.assertRegex(en, "[A-Za-z]")
                self.assertRegex(ar, "[\u0600-\u06ff]")
                for value in (en, ar):
                    self.assertTrue(value.endswith("."))
                    self.assertNotIn("\n", value)
                    self.assertNotIn(";", value)

    def test_language_does_not_change_the_decision(self):
        source = {"status": "success", "managed": {"references": [
            {"name": "Example", "state": "not_found_locally"}]}}
        ar = contract.cli_result("resolve-deps", source)
        intro = language.markdown_intro("resolve-deps", source)
        with patch.dict(os.environ, {"BINTRA_REPORT_LANGUAGE": "en"}):
            en = contract.cli_result("resolve-deps", source)
        self.assertEqual(ar["coverage"], "partial")
        self.assertNotIn("statements", ar)
        self.assertNotIn("statements", contract.output_schema(ar["tool"])["properties"])
        ar_text = language.statements(ar, "ar")
        en_text = language.statements(en, "en")
        self.assertEqual(ar, en)
        self.assertNotEqual(ar_text, en_text)
        self.assertTrue(all(line in intro for line in ar_text))
        self.assertIn(language.OBSERVATIONS["not_found_locally"][0], en_text)
        self.assertIn(language.ISSUES["managed_binding_unverified"][0], en_text)

    def test_partial_and_unknown_status(self):
        for status in ("partial", "partial_aborted", "partial_success", "unmapped_value"):
            raw = {"status": status, "message": "Do not copy this sentence."}
            result = contract.cli_result("inspect", raw)
            self.assertEqual(result["coverage"], "partial")
            self.assertEqual(result["issues"][0]["code"], "status_unknown" if status == "unmapped_value" else "partial")
            self.assertNotIn(raw["message"], " ".join(language.statements(result)))
            self.assertEqual(result["data"], raw)

    def test_limits_and_omissions(self):
        result = contract.cli_result("diff-binaries", {"similarity_scope": "PE_STRUCTURE_ONLY",
                                     "pe_semantic_similarity": None, "behavioral_equivalence_established": False})
        self.assertEqual(result["limits"], ["behavioral_equivalence_unverified"])
        self.assertEqual(contract.cli_result("crash-rca", {"status": "ok"})["limits"], ["fault_location_not_cause"])
        self.assertIn(language.LIMITS["behavioral_equivalence_unverified"][1], language.statements(result))
        session = contract.cli_result("etw-capture", {"event_sources": {"toolhelp_module_baseline": 2}})
        self.assertEqual(session["limits"], ["inactivity_not_established"])
        self.assertIn(language.LIMITS["inactivity_not_established"][1], language.statements(session))
        self.assertNotIn(language.OBSERVATIONS["etw_native"][1], language.statements(session))
        output = BintraMcpServer()._format_tool_result("bintra_inspect_binary", {"max_list_items": 1},
                                                       {"status": "ok", "rows": [1, 2]})
        self.assertIn(language.LIMITS["omissions"][1], language.statements(output["structuredContent"]))

    def test_file_error_classification(self):
        server = BintraMcpServer()
        for number, reason, state in [(32, "sharing_violation", "failed"), (33, "lock_violation", "failed"),
                                      (5, "access_denied", "denied")]:
            err = PermissionError("fixture")
            err.winerror = number
            with patch.object(server, "dispatch_tool", side_effect=err) as dispatch:
                response = server.handle_tools_call({"name": "bintra_inspect_binary",
                                                     "arguments": {"file_path": __file__}})
                dispatch.assert_called_once()
                result = response["structuredContent"]
                self.assertEqual(result["execution"], state)
                self.assertEqual(result["issues"][0]["code"], reason)
                self.assertEqual(result["data"]["winerror"], number)

    def test_default_is_unchanged(self):
        with patch.dict(os.environ, {"BINTRA_REPORT_VERSION": ""}):
            raw = {"status": "success"}
            self.assertEqual(json.loads(contract.render("inspect", raw)), raw)
            self.assertEqual(language.markdown_intro("inspect", raw), "")
