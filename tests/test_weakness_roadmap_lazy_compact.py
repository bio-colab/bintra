# -*- coding: utf-8 -*-
"""Weakness roadmap continuation guards (2026-12-19, VM copy only).

Item 1: lazy capstone in crash_rca_engine. Before: importing the
runtime_telemetry package (hence every host-audit CLI path in the
runtime command module: etw-audit, dmp-inspect, ...) eagerly imported
capstone via crash_rca_engine's top-level import; measured median of 5
fresh processes, package import 88.3ms inner / 147.0ms wall, CLI
etw-audit 200.6ms wall, capstone in sys.modules. After: capstone loads
only on first actual disassembly; crash RCA results unchanged.

Item 2: legacy MCP compact truncation honesty. Before: compact /
summary_only token diet capped the capabilities manifest at 20 of 51
tools while total_tools still read 51, with only prune_payload's
underscored _tools_truncated marker hinting at the omission. After:
truncation is declared in first-class fields (tools_total,
tools_returned, tools_omitted, truncated, omitted_tool_names);
default non-compact output is unchanged (no new fields).
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


def _fresh(code):
    proc = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


class TestLazyCapstone(unittest.TestCase):
    def test_host_import_does_not_load_capstone(self):
        out = _fresh(
            "import sys; sys.path.insert(0, %r);"
            "from windows_intelligence.runtime_telemetry import MiniDumpParser;"
            "from windows_intelligence.runtime_telemetry.crash_rca_engine import CrashRootCauseAnalyzer;"
            "import bintra_cli.commands.runtime;"
            "print('capstone' in sys.modules)" % SRC_DIR
        )
        self.assertEqual(out, "False")

    def test_disassembly_loads_capstone_and_still_works(self):
        # Dump-memory code bytes: mov rax, qword ptr [rcx + 0x28]; ret
        with tempfile.TemporaryDirectory() as td:
            dump_path = os.path.join(td, "crash.dmp")
            with open(dump_path, "wb") as fh:
                fh.write(b"\x00" * 16 + bytes.fromhex("488b4128c3") + b"\x00" * 32)
            code = (
                "import sys, json; sys.path.insert(0, %r);"
                "from windows_intelligence.runtime_telemetry.crash_rca_engine import CrashRootCauseAnalyzer;"
                "before = 'capstone' in sys.modules;"
                "parsed = {'file_path': %r, 'modules': [], 'memory_ranges': "
                "[{'start_va': 0x140001050, 'end_va': 0x140001050 + 37, 'file_rva': 16}]};"
                "win = CrashRootCauseAnalyzer._disassemble_fault_window("
                "binary_path=None, fault_module='target.exe', fault_rva=0x1050,"
                "arch='x64', parsed_dump=parsed, fault_va=0x140001050);"
                "print(json.dumps({'before': before, 'after': 'capstone' in sys.modules,"
                "'available': win.get('available'), 'code_source': win.get('code_source'),"
                "'mnemonic': (win.get('offending_instruction') or {}).get('mnemonic'),"
                "'op_str': (win.get('offending_instruction') or {}).get('op_str')}))"
            ) % (SRC_DIR, dump_path)
            data = json.loads(_fresh(code))
        self.assertIs(data["before"], False)
        self.assertIs(data["after"], True)
        self.assertIs(data["available"], True)
        self.assertEqual(data["code_source"], "DUMP_MEMORY")
        self.assertEqual(data["mnemonic"], "mov")
        self.assertIn("rcx + 0x28", data["op_str"])

    def test_unmapped_fault_does_not_load_capstone(self):
        out = _fresh(
            "import sys, json; sys.path.insert(0, %r);"
            "from windows_intelligence.runtime_telemetry.crash_rca_engine import CrashRootCauseAnalyzer;"
            "win = CrashRootCauseAnalyzer._disassemble_fault_window("
            "binary_path=None, fault_module='UNKNOWN_MODULE', fault_rva=0,"
            "arch='x64', parsed_dump={'modules': []}, fault_va=0);"
            "print(json.dumps({'available': win['available'],"
            "'capstone_loaded': 'capstone' in sys.modules}))" % SRC_DIR
        )
        data = json.loads(out)
        self.assertIs(data["available"], False)
        self.assertIs(data["capstone_loaded"], False)

    def test_has_capstone_lazy_surface_and_monkeypatch(self):
        from windows_intelligence.runtime_telemetry import crash_rca_engine as engine
        # PEP 562 surface: probing HAS_CAPSTONE loads capstone and answers
        # truthfully (capstone is installed in this environment).
        self.assertIs(engine.HAS_CAPSTONE, True)
        self.assertIsNotNone(engine.Cs)
        # Explicit HAS_CAPSTONE=False (old eager-global pattern) still
        # forces the unavailable path.
        engine.HAS_CAPSTONE = False
        try:
            win = engine.CrashRootCauseAnalyzer._disassemble_fault_window(
                binary_path=None, fault_module="target.exe", fault_rva=0x1050,
                arch="x64", parsed_dump={"modules": []}, fault_va=0x140001050,
            )
        finally:
            del engine.HAS_CAPSTONE
        self.assertIs(win["available"], False)
        self.assertIn("not installed", win["reason"])


class TestCompactTruncationDeclared(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mcp_server import BintraMcpServer
        cls.srv = BintraMcpServer()

    def _caps(self, args):
        resp = self.srv.handle_tools_call(
            {"name": "bintra_list_capabilities", "arguments": args})
        return json.loads(resp["content"][0]["text"])

    def _assert_declared(self, data, full_names):
        self.assertIs(data["truncated"], True)
        self.assertEqual(data["tools_total"], len(full_names))
        self.assertEqual(data["tools_returned"], len(data["tools"]))
        self.assertEqual(data["tools_omitted"],
                         data["tools_total"] - data["tools_returned"])
        self.assertEqual(len(data["omitted_tool_names"]), data["tools_omitted"])
        returned = [t["name"] for t in data["tools"]]
        # Returned + omitted reconstruct the full manifest exactly.
        self.assertEqual(returned + data["omitted_tool_names"], full_names)

    def test_default_non_compact_unchanged_no_truncation_fields(self):
        data = self._caps({})
        self.assertEqual(len(data["tools"]), data["total_tools"])
        for field in ("tools_total", "tools_returned", "tools_omitted",
                      "truncated", "omitted_tool_names"):
            self.assertNotIn(field, data)

    def test_legacy_compact_declares_truncation(self):
        full = self._caps({})
        full_names = [t["name"] for t in full["tools"]]
        data = self._caps({"compact": True})
        # Legacy diet cap is 20 (was 20 returned of 51, undeclared).
        self.assertEqual(len(data["tools"]), 20)
        self.assertEqual(data["total_tools"], len(full_names))
        self._assert_declared(data, full_names)

    def test_summary_only_and_compact_summary_declare_truncation(self):
        full_names = [t["name"] for t in self._caps({})["tools"]]
        for args in ({"summary_only": True},
                     {"compact": True, "summary": True},
                     {"max_list_items": 5}):
            with self.subTest(args=args):
                data = self._caps(args)
                self._assert_declared(data, full_names)
        self.assertEqual(len(self._caps({"max_list_items": 5})["tools"]), 5)

    def test_compact_env_declares_truncation(self):
        full_names = [t["name"] for t in self._caps({})["tools"]]
        with mock.patch.dict(os.environ, {"BINTRA_COMPACT_OUTPUT": "1"}):
            data = self._caps({})
        self._assert_declared(data, full_names)

    def test_platform_filter_truncation_counts_filtered_total(self):
        full = self._caps({"platform_filter": "cross_platform"})
        full_names = [t["name"] for t in full["tools"]]
        self.assertGreater(len(full_names), 20)
        data = self._caps({"compact": True,
                           "platform_filter": "cross_platform"})
        self._assert_declared(data, full_names)

    def test_no_truncation_no_fields_when_cap_not_hit(self):
        data = self._caps({"compact": True, "max_list_items": 1000})
        self.assertEqual(len(data["tools"]), data["total_tools"])
        for field in ("tools_total", "tools_returned", "tools_omitted",
                      "truncated", "omitted_tool_names"):
            self.assertNotIn(field, data)

    def test_truncation_fields_declared_in_output_schema(self):
        from bintra_mcp.tool_schemas import TOOLS_REGISTRY
        tool = next(t for t in TOOLS_REGISTRY
                    if t["name"] == "bintra_list_capabilities")
        props = tool["outputSchema"]["properties"]
        for field in ("tools_total", "tools_returned", "tools_omitted",
                      "truncated", "omitted_tool_names"):
            self.assertIn(field, props)


if __name__ == "__main__":
    unittest.main()
