"""Lossless MCP discovery and single-copy response regressions."""
import copy
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from bintra_mcp.agent_transport import KEY, expand_catalog
from bintra_reporting.contract import serialize
from mcp_server import BintraMcpServer
from token_telemetry import compact_tool_schema


@patch.dict(os.environ, {"BINTRA_REPORT_VERSION": "1", "BINTRA_REPORT_GROUPS": "all",
                        "BINTRA_TOKEN_TELEMETRY": "0", "BINTRA_MCP_PROFILE": "all"})
class AgentTransportTests(unittest.TestCase):
    def test_lossless_page_and_profiles(self):
        server = BintraMcpServer()
        for compact in (False, True):
            for profile in ("all", "windows", "static"):
                args = {"profile": profile, "compact": compact}
                for cursor in (None, "0", str(server.TOOLS_LIST_PAGE_SIZE)):
                    if cursor and int(cursor) >= len(server.handle_tools_list(args)["tools"]):
                        continue
                    params = dict(args, cursor=cursor)
                    normal = server.handle_tools_list(params)
                    packed = server.handle_tools_list(dict(params, _meta={KEY: True}))
                    original = copy.deepcopy(packed)
                    restored = expand_catalog(packed)
                    self.assertEqual(restored["tools"], normal["tools"])
                    self.assertEqual(restored.get("nextCursor"), normal.get("nextCursor"))
                    self.assertEqual(original, packed)
                    if profile == "all" and cursor is None:
                        self.assertLess(len(serialize(packed)), len(serialize(normal)) * 0.5)

    def test_mixed_groups_and_legacy(self):
        for groups in ("pilot", "windows,analysis", "other"):
            with patch.dict(os.environ, {"BINTRA_REPORT_GROUPS": groups}):
                server = BintraMcpServer()
                regular = server.handle_tools_list({})
                page = server.handle_tools_list({"_meta": {KEY: True}})
                self.assertEqual(expand_catalog(page)["tools"], regular["tools"])
                self.assertEqual(set(page["_meta"][KEY]["schema"]["properties"]["tool"]["enum"]),
                                 server.report_tools)
        with patch.dict(os.environ, {"BINTRA_REPORT_VERSION": ""}):
            server = BintraMcpServer()
            self.assertEqual(server.handle_tools_list({}), server.handle_tools_list({"_meta": {KEY: True}}))
            self.assertTrue(server.handle_tools_call({"name": "bintra_list_capabilities",
                                                      "_meta": {KEY: True}})["content"])

    def test_stateless_success_and_failure(self):
        server = BintraMcpServer()
        for args in ({"command_id": "list"}, {"invalid_argument": True}):
            responses = []
            for enabled in (False, True, "true", False):
                params = {"name": "bintra_win_catalog_cmd", "arguments": args, "_meta": {KEY: enabled}}
                reply = server._handle_single_request({"id": 1, "method": "tools/call",
                                                       "params": params, "jsonrpc": "2.0"})["result"]
                responses.append(reply)
                self.assertEqual(reply["isError"], "invalid_argument" in args)
                self.assertEqual(reply["structuredContent"], responses[0]["structuredContent"])
                if enabled is True:
                    self.assertEqual(reply["content"], [])
                else:
                    self.assertEqual(json.loads(reply["content"][0]["text"]), reply["structuredContent"])
            self.assertLess(len(serialize(responses[1])), len(serialize(responses[0])))

    def test_compact_preserves_constraints(self):
        prop = {"type": "array", "description": "Optional detail", "minItems": 1,
                "maxItems": 8, "items": {"type": "number", "minimum": 0}}
        schema = {"type": "object", "properties": {"list": prop}, "additionalProperties": False,
                  "oneOf": [{"required": ["list"]}]}
        expected = copy.deepcopy(schema)
        del expected["properties"]["list"]["description"]
        result = compact_tool_schema({"name": "example", "inputSchema": schema})
        self.assertEqual(result["inputSchema"], expected)
        self.assertIn("description", prop)
