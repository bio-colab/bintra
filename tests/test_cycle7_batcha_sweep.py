# -*- coding: utf-8 -*-
"""Cycle 7 batch A ground-truth guards (full MCP sweep findings).

1. Ghidra sensitive-API detection ignored P-Code CALL target_name in
   in-memory search/list/inspect/profile (SQLite ingest merged it), so
   sensitive_only missed a planted VirtualAlloc caller that call-graph
   reachability reported.
2. PE long section names ("/<offset>" into COFF string table, MinGW
   .debug_*) were reported raw, disagreeing with objdump.
3. Evidence graph / correlate labelled a Linux host "Windows NT" /
   "Windows Build None".
4. Linux process list reported user "Unknown" for every process despite
   a readable Uid line (resolve_users default off, MCP never set it).
5. /proc/<pid>/mem refusal claimed ptrace limits reads to "same-user"
   processes; ground truth: same-user (root) non-descendant is refused
   under yama scope 1 without CAP_SYS_PTRACE.
"""
import os
import struct
import sys
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from ghidra_export_store import GhidraExportStore


def _export():
    return {"program_name": "t", "functions": [
        {"name": "helper", "entry_point": "0x2000", "callees": ["VirtualAlloc"],
         "pcode_ops": [{"opcode": "CALL", "target_name": "VirtualAlloc",
                        "address": "0x2010"}], "xrefs": []},
        {"name": "clone_helper", "entry_point": "0x4000", "callees": [],
         "pcode_ops": [{"opcode": "CALL", "target_name": "VirtualAlloc",
                        "address": "0x4010"}], "xrefs": []},
        {"name": "plain", "entry_point": "0x3000", "callees": [],
         "pcode_ops": [{"opcode": "INT_ADD", "inputs": ["x"], "output": "y"}],
         "xrefs": []},
    ]}


class TestSensitiveFromPcode(unittest.TestCase):
    def test_sensitive_only_search_includes_pcode_caller(self):
        r = GhidraExportStore.from_path(_export()).search_functions(
            sensitive_only=True)
        self.assertEqual({m["name"] for m in r["matches"]},
                         {"helper", "clone_helper"})
        self.assertTrue(all(m["has_sensitive_api"] for m in r["matches"]))

    def test_list_inspect_profile_agree(self):
        st = GhidraExportStore.from_path(_export())
        self.assertEqual({f["name"] for f in st.list_functions(sensitive_only=True)},
                         {"helper", "clone_helper"})
        self.assertIn("VirtualAlloc",
                      st.inspect_function("clone_helper")["sensitive_apis_called"])
        prof = st.query_computational_profile()
        self.assertEqual(prof["sensitive_api_functions_count"], 2)


def _pe_with_long_section():
    """Minimal PE32+ with one section named /4 -> '.debug_info'."""
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    # COFF: machine, 1 section, sym_ptr=0x400, num_sym=1, opt_size=240
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 1, 0, 0x400, 1, 240, 0x22)
    opt = 0x84 + 20
    struct.pack_into("<H", buf, opt, 0x20B)
    struct.pack_into("<I", buf, opt + 108, 16)  # num_rva_sizes
    sec = opt + 240
    buf[sec:sec + 8] = b"/4\x00\x00\x00\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec + 8,
                     0x100, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x40000040)
    # symbol table 18 bytes at 0x400, string table at 0x412: size + name
    name = b".debug_info\x00"
    struct.pack_into("<I", buf, 0x412, 4 + len(name))
    buf[0x416:0x416 + len(name)] = name
    return bytes(buf)


class TestPeLongSectionNames(unittest.TestCase):
    def test_inspect_resolves_coff_string_table_name(self):
        from binary_neural_engine import BinaryFormatInspector
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "t.exe")
            with open(p, "wb") as f:
                f.write(_pe_with_long_section())
            info = BinaryFormatInspector.inspect(p)
            self.assertEqual([s["name"] for s in info["sections"]],
                             [".debug_info"])

    def test_pe_deep_layout_resolves_name(self):
        from pe_deep_forensics import _parse_pe_layout
        layout = _parse_pe_layout(_pe_with_long_section())
        self.assertEqual(layout["sections"][0]["name"], ".debug_info")

    def test_slack_inspector_resolves_name(self):
        from windows_intelligence.evidence_engine.binary_slack_inspector import (
            BinarySlackInspector)
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "t.exe")
            with open(p, "wb") as f:
                f.write(_pe_with_long_section())
            r = BinarySlackInspector.inspect_pe_file(p)
            self.assertEqual(r["sections"][0]["name"], ".debug_info")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux host label")
class TestLinuxHostHonesty(unittest.TestCase):
    def test_evidence_graph_host_node_not_windows(self):
        from windows_intelligence.evidence_engine.causality_synthesizer import (
            CausalitySynthesizer)
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "t.exe")
            with open(p, "wb") as f:
                f.write(_pe_with_long_section())
            g = CausalitySynthesizer.build_evidence_graph(p)
            node = g.nodes["HOST_OS"]
            self.assertNotIn("Windows", node.label)
            self.assertFalse(node.properties.get("is_windows"))

    def test_process_list_resolves_user(self):
        from windows_intelligence.process_intelligence.task_manager import (
            TaskManagerInspector)
        r = TaskManagerInspector.list_processes(limit=50)
        users = {p.get("user") for p in r["processes"]}
        self.assertNotEqual(users, {"Unknown"})
        self.assertIn("root", users)

    def test_ptrace_refusal_message_accurate(self):
        from windows_intelligence.runtime_telemetry.virtual_memory_inspector import (
            VirtualMemoryInspector)
        # PID 1 is not a descendant of this test process.
        try:
            VirtualMemoryInspector._read_process_memory_linux(1, 0x1000, 16)
            self.skipTest("host permits reading PID 1 memory")
        except PermissionError as exc:
            self.assertIn("descendants", str(exc))
            self.assertNotIn("limits memory reads to same-user", str(exc))


if __name__ == "__main__":
    unittest.main()
