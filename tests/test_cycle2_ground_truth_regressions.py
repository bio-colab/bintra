# -*- coding: utf-8 -*-
"""Cycle-2 (phase 4) ground-truth regressions.

Each test guards a defect proven against an independent ground truth on
2026-12-17 with the bench targets (target ELF / target.exe PE) and this VM:
1. slack-audit called the declared COFF symbol+string table (40236 bytes,
   1872 symbols in bench/target.exe) UNMAPPED_PE_OVERLAY.
2. Triage summary/graph entropy for ELF was an equal-weight mean of section
   entropies (2.604) contradicting whole-file entropy (1.7832) in the same
   report; the ELF evidence-graph node was typed PE_BINARY / "target.exe".
3. port-audit counted 31 undetected ttyS placeholders (sysfs type=0) as
   STANDARD_PHYSICAL_UART ports.
4. Triage overall status stayed "ok" over anomaly stages (truncated PE)
   and parse-warning inspections (100-byte ELF, 0/31 sections parsed).
"""
import os
import struct
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


def _pe_with_coff_table(trailing=b""):
    """Minimal PE32+: one 512-byte section, then a declared COFF symbol
    table (2 symbols x 18 bytes) + string table, then optional trailing."""
    pe = bytearray(0x400)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    section_end = 0x200 + 0x200
    # COFF header: machine, nsections, timestamp, PointerToSymbolTable,
    # NumberOfSymbols, SizeOfOptionalHeader, characteristics
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 1, 0, section_end, 2, 0xF0, 0x22)
    struct.pack_into("<H", pe, 0x84 + 20, 0x20B)
    sec_off = 0x80 + 24 + 0xF0
    pe[sec_off:sec_off + 5] = b".text"
    struct.pack_into("<IIII", pe, sec_off + 8, 0x200, 0x1000, 0x200, 0x200)
    symtab = bytes(2 * 18)
    strings = struct.pack("<I", 4 + 5) + b"main\x00"
    return bytes(pe) + symtab + strings + trailing


class TestCoffSymbolTableOverlay(unittest.TestCase):
    def _inspect(self, data):
        from windows_intelligence.evidence_engine.binary_slack_inspector import BinarySlackInspector
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            f.write(data)
            path = f.name
        try:
            return BinarySlackInspector.inspect_file(path)
        finally:
            os.unlink(path)

    def test_coff_table_is_known_region_not_unmapped_overlay(self):
        res = self._inspect(_pe_with_coff_table())
        self.assertEqual(res["slack_type"], "PE_COFF_SYMBOL_TABLE_REGION")
        self.assertEqual(res["unknown_overlay_bytes"], 0)
        self.assertEqual(res["coff_symbol_table"]["symbol_count"], 2)
        self.assertEqual(res["known_overlay_bytes"], 2 * 18 + 9)

    def test_coff_table_with_trailing_data_still_flags_unknown(self):
        res = self._inspect(_pe_with_coff_table(trailing=b"X" * 64))
        self.assertEqual(res["slack_type"], "PE_COFF_SYMBOL_TABLE_WITH_TRAILING_SLACK")
        self.assertEqual(res["unknown_overlay_bytes"], 64)


class TestEntropyAndGraphHonesty(unittest.TestCase):
    ELF_SECTIONS = [
        {"name": "", "size": 0, "shannon_entropy": 0.0},
        {"name": ".text", "size": 1000, "shannon_entropy": 6.0},
        {"name": ".rodata", "size": 100, "shannon_entropy": 3.0},
    ]

    def test_summary_entropy_prefers_whole_file_measurement(self):
        from analysis_orchestrator import BinaryTriageOrchestrator
        summary = BinaryTriageOrchestrator._synthesize_triage_summary(
            can_path="/tmp/target",
            pe_inspect={"format": "ELF", "sections": self.ELF_SECTIONS},
            pe_forensics=None, sig_intel=None, deobf=None, crash_rca=None,
            ghidra_cg=None,
            hybrid_res={"overall_shannon_entropy": 1.7832,
                        "embedded_logic_assets_count": 0},
        )
        self.assertIn("Observed Shannon entropy: 1.78", summary["observed_facts"])

    def test_summary_entropy_fallback_is_size_weighted(self):
        from analysis_orchestrator import BinaryTriageOrchestrator
        summary = BinaryTriageOrchestrator._synthesize_triage_summary(
            can_path="/tmp/target",
            pe_inspect={"format": "ELF", "sections": self.ELF_SECTIONS},
            pe_forensics=None, sig_intel=None, deobf=None, crash_rca=None,
            ghidra_cg=None,
        )
        # (6*1000 + 3*100) / 1100 = 5.727; equal-weight mean would be 3.0.
        self.assertIn("Observed Shannon entropy: 5.73", summary["observed_facts"])

    def test_elf_graph_node_is_not_pe_binary(self):
        from windows_intelligence.evidence_engine.graph_model import fuse_static_dynamic_ghidra
        fused = fuse_static_dynamic_ghidra(
            binary_inspection={"format": "ELF", "sha256": "ab" * 32,
                               "sections": self.ELF_SECTIONS},
            embedded_ai_scan={"overall_shannon_entropy": 1.7832},
        )
        nodes = fused["fused_graph"]["nodes"]
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["type"], "ELF_BINARY")
        self.assertTrue(nodes[0]["id"].startswith("elf:"))
        self.assertNotEqual(nodes[0]["label"], "target.exe")
        self.assertEqual(nodes[0]["properties"]["entropy"], 1.7832)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux sysfs ports")
class TestPortPlaceholders(unittest.TestCase):
    def test_undetected_ttys_placeholders_not_counted_as_physical(self):
        from windows_intelligence.system_introspection.port_inspector import PortInspector
        res = PortInspector.audit_serial_ports()
        ports = res["ports"]
        placeholders = [p for p in ports if p.get("is_undetected_placeholder")]
        for p in placeholders:
            self.assertEqual(p["port_type"], "UNDETECTED_UART_PLACEHOLDER")
            self.assertEqual(p["uart_type_code"], 0)
        self.assertEqual(res["undetected_placeholder_count"], len(placeholders))
        self.assertEqual(res["total_ports"], len(ports) - len(placeholders))
        # Cross-check against sysfs ground truth for every ttyS entry.
        for p in ports:
            name = os.path.basename(p["port_name"])
            if name.startswith("ttyS"):
                with open(f"/sys/class/tty/{name}/type") as f:
                    self.assertEqual(p["uart_type_code"], int(f.read().strip()))


class TestTriageStatusOverAnomaly(unittest.TestCase):
    def test_truncated_pe_triages_partial_not_ok(self):
        from analysis_orchestrator import BinaryTriageOrchestrator
        data = _pe_with_coff_table()
        # Cut inside the declared section: slack stage reports anomaly.
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "truncated.exe")
            with open(path, "wb") as f:
                f.write(data[:0x300])
            res = BinaryTriageOrchestrator.triage_binary(path)
        self.assertEqual(res["stage_statuses"]["slack_and_overlay"]["status"], "anomaly")
        self.assertEqual(res["status"], "partial_success")
        self.assertIn("slack_and_overlay", res["partial_stages"])


if __name__ == "__main__":
    unittest.main()
