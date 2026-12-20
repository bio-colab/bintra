"""Offline report parity. No registered producer is invoked in the matrix."""
import copy
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from bintra_cli.registry import COMMANDS as CLI
from bintra_mcp.tool_schemas import TOOLS_REGISTRY
from bintra_reporting import contract, signals_failure
from bintra_reporting.catalog import COMMANDS, GROUPS
from mcp_server import BintraMcpServer


@patch.dict(os.environ, {"BINTRA_REPORT_VERSION": "1", "BINTRA_REPORT_GROUPS": "all",
                         "BINTRA_TOKEN_TELEMETRY": "0", "BINTRA_COMPACT_OUTPUT": "0",
                         "BINTRA_MCP_PROFILE": "all"})
class RolloutTests(unittest.TestCase):
    def test_registry_and_rollback(self):
        tools = {tool["name"] for tool in TOOLS_REGISTRY}
        self.assertEqual(tools, set(COMMANDS.values()))
        self.assertFalse(set(COMMANDS) - set(CLI))
        self.assertEqual(sum(len(g) for g in GROUPS.values()), len(tools))
        self.assertEqual(sum(len(v.split()) for g in GROUPS.values() for v in g.values()), len(COMMANDS))
        server = BintraMcpServer()
        for name, group in GROUPS.items():
            with patch.dict(os.environ, {"BINTRA_REPORT_GROUPS": name}):
                self.assertEqual(BintraMcpServer().report_tools, {"bintra_" + k for k in group})
                self.assertEqual(server.report_tools, tools)
        with patch.dict(os.environ, {"BINTRA_REPORT_VERSION": ""}):
            legacy = BintraMcpServer()
            for cmd in COMMANDS:
                self.assertEqual(contract.render(cmd, {"items": []}, indent=2),
                                 json.dumps({"items": []}, indent=2))
            self.assertFalse(legacy.report_tools)

    def test_report_equivalence(self):
        server = BintraMcpServer()
        advertised = server.handle_tools_list({"compact": False})["tools"]
        schemas = {tool["name"]: tool["outputSchema"] for tool in advertised}
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            validators = {}
        else:
            validators = {name: Draft202012Validator(schema) for name, schema in schemas.items()}
        for command, name in COMMANDS.items():
            for raw, execution in [
                ({"status": "success", "items": [], "valid": False, "count": 0, "value": None}, "completed"),
                ({"status": "partial_success", "reason": "fixture"}, "completed"),
                ({"status": "error", "error": "fixture"}, "failed"),
                ({"status": "timeout"}, "failed"),
                ({"decision": "DENY"}, "denied"),
                ({"status": "skipped"}, "skipped"),
            ]:
                with self.subTest(command=command, raw=raw):
                    original = copy.deepcopy(raw)
                    response = server._format_tool_result(name, {}, raw)
                    result = response["structuredContent"]
                    self.assertEqual(json.loads(response["content"][0]["text"]), result)
                    self.assertEqual(json.loads(contract.render(command, raw)), result)
                    self.assertEqual(result["execution"], execution)
                    self.assertEqual(response["isError"], execution in ("failed", "denied"))
                    self.assertEqual(result["data"], original)
                    self.assertEqual(raw, original)
                    self.assertEqual(result["tool"], name)
                    self.assertFalse(set(schemas[name]["required"]) - result.keys())
                    if validators:
                        validators[name].validate(result)

    def test_list_and_view(self):
        server = BintraMcpServer()
        tool = COMMANDS["proc-list"]
        raw = [{"x": 0}, {"x": 2}]
        view = server._format_tool_result(tool, {"max_list_items": 1}, raw)["structuredContent"]
        self.assertEqual(view["data"]["items"], raw[:1])
        self.assertEqual(view["view"]["omissions"], [
            {"path": "/data/items", "reason": "limit", "total": 2, "shown": 1, "omitted": 1}
        ])
        self.assertEqual(contract.cli_result("proc-list", [])["data"], {"items": []})
        self.assertFalse(signals_failure(view))
        self.assertEqual(len(raw), 2)

    def test_catalog_and_forwarded_commands(self):
        server = BintraMcpServer()
        response = server.handle_tools_call({"name": "bintra_win_catalog_cmd", "arguments": {"command_id": "list"}})
        result = response["structuredContent"]
        self.assertEqual(result["execution"], "completed")
        self.assertEqual(contract.cli_result("win-cmd", result["data"]["commands"]), result)
        capabilities = server.handle_tools_call({"name": "bintra_list_capabilities", "arguments": {}})
        self.assertIn("total_tools", capabilities["structuredContent"]["data"])

    def test_invalid_group_and_failures(self):
        with patch.dict(os.environ, {"BINTRA_REPORT_GROUPS": "pilot,typo"}):
            with self.assertRaises(ValueError):
                contract.selected_tools()
        server = BintraMcpServer()
        for tool in ("bintra_inspect_binary", "bintra_win_catalog_cmd", "bintra_ghidra_analyze"):
            result = server.handle_tools_call({"name": tool, "arguments": {"invalid_argument": 1}})
            self.assertTrue(result["isError"])
            self.assertEqual(result["structuredContent"]["execution"], "failed")
