# -*- coding: utf-8 -*-
"""Cycle-4 (phase 4, area B) ground-truth regressions.

Every defect below was proven against crafted/known ground truth on
2026-12-17 before fixing (VM copy only):
1. Hybrid scan: invalid-JSON / out-of-file-offset / metadata-only
   safetensors headers and bare/absurd-count GGUF reported HIGH; a valid
   safetensors header was missed when a later {"__metadata__ string
   existed; a DirectML string alone was a "verified binding" at HIGH.
2. Slack: ELF overlay invisible (GENERIC/CLEAN_EXACT_EOF), 0-section PE
   always clean, raw_ptr=0 section invented an end at 512, nonzero PE
   inter-section gap invisible, generic files claimed clean EOF.
3. Diff: ELF-vs-PE mislabelled target as "non-PE", identical invalid-MZ
   raised instead of identical-bytes, ELF-vs-ELF unsupported.
4. Crash: stream-less MDMP parsed success/0 streams and RCA "succeeded"
   with exception 0; unknown code 0xDEADBEEF + poison target fabricated
   USE_AFTER_FREE.
5. CPython: live 3.12 dict (dk_kind=1, 16B entries) parsed with a 24B
   stride into garbled pointers; garbage buffers returned status=ok.
6. Sensory: ELF code sample was the ELF header (taste valid=False,
   embedding 0.0, still 0.97); 10/10 senses "active" for garbage and for
   the synthetic default, with no measured-vs-claimed accounting.
"""
import ctypes
import json
import os
import struct
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)
BENCH = os.path.join(os.path.dirname(__file__), "..", "..", "bench")


def _write(td, name, data):
    path = os.path.join(td, name)
    with open(path, "wb") as f:
        f.write(data)
    return path


def _safetensors_blob(offset=0x100):
    hdr = {"w": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]},
           "b": {"dtype": "F32", "shape": [2], "data_offsets": [16, 24]}}
    hj = json.dumps(hdr).encode()
    return b"\x90" * offset + struct.pack("<Q", len(hj)) + hj + bytes(range(24))


class TestHybridGroundTruth(unittest.TestCase):
    def _scan(self, data):
        from binary_neural_engine import HybridBinaryDissector
        with tempfile.TemporaryDirectory() as td:
            return HybridBinaryDissector.scan_for_embedded_logic(_write(td, "x.bin", data))

    def test_valid_safetensors_at_known_offset(self):
        res = self._scan(_safetensors_blob(0x100) + b"\xcc" * 32)
        st = [f for f in res["findings"] if f["identifier"] == "Safetensors"]
        self.assertEqual(len(st), 1)
        self.assertEqual(st[0]["file_offset"], "0x100")
        self.assertEqual(st[0]["tensors_count"], 2)
        self.assertTrue(res["is_hybrid_binary"])

    def test_fake_safetensors_rejected(self):
        cases = [
            b'{"w": {"dtype": "F32", "shape": [999,999], "data_offsets": [0, 999999]}}',
            b'{"w": dtype shape not json at all padding padding}',
            json.dumps({"__metadata__": {"a": "b"}}).encode(),  # no tensors
            json.dumps({"w": {"dtype": "F32", "shape": [3], "data_offsets": [0, 16]}}).encode(),  # size mismatch
        ]
        for fake in cases:
            res = self._scan(b"\x90" * 64 + struct.pack("<Q", len(fake)) + fake + b"\x00" * 16)
            self.assertEqual([f for f in res["findings"] if f["identifier"] == "Safetensors"], [], fake)
            self.assertFalse(res["is_hybrid_binary"], fake)

    def test_valid_safetensors_before_later_metadata_string(self):
        res = self._scan(_safetensors_blob(0x40) + b'{"__metadata__": {"x":"y"}}')
        st = [f for f in res["findings"] if f["identifier"] == "Safetensors"]
        self.assertEqual(len(st), 1)
        self.assertEqual(st[0]["file_offset"], "0x40")

    def test_gguf_bare_and_absurd_counts_are_low_only(self):
        for data in (b"xxGGUF" + struct.pack("<I", 3),
                     b"GGUF" + struct.pack("<IQQ", 3, 10**12, 10**12)):
            res = self._scan(data)
            self.assertTrue(res["findings"])
            self.assertTrue(all(f["confidence"] == "LOW" for f in res["findings"]))
            self.assertFalse(res["is_hybrid_binary"])

    def test_gguf_plausible_header_high(self):
        data = b"GGUF" + struct.pack("<IQQ", 3, 1, 1) + bytes(200)
        res = self._scan(data)
        gg = [f for f in res["findings"] if f["identifier"] == "GGUF_v3"]
        self.assertEqual(len(gg), 1)
        self.assertEqual(gg[0]["tensor_count"], 1)

    def test_directml_string_is_medium_marker_not_verified_binding(self):
        res = self._scan(b"docs mention DirectML.dll here")
        f = res["findings"][0]
        self.assertEqual(f["confidence"], "MEDIUM")
        self.assertIn("does not prove", f["details"])


def _craft_pe(nsec=1, raw_ptr=0x200, raw_size=0x10, total=0x210):
    b = bytearray(total)
    b[:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", b, 0x84, 0x8664, nsec, 0, 0, 0, 240, 0)
    struct.pack_into("<H", b, 0x98, 0x20B)
    so = 0x98 + 240
    for i in range(nsec):
        b[so + i * 40:so + i * 40 + 5] = b".text"
        struct.pack_into("<IIII", b, so + i * 40 + 8, raw_size, 0x1000, raw_size, raw_ptr)
    return bytes(b)


class TestSlackGroundTruth(unittest.TestCase):
    def _inspect(self, data, name="x.bin"):
        from windows_intelligence.evidence_engine.binary_slack_inspector import BinarySlackInspector
        with tempfile.TemporaryDirectory() as td:
            return BinarySlackInspector.inspect_file(_write(td, name, data))

    @unittest.skipUnless(os.path.isfile(os.path.join(BENCH, "target")), "bench target absent")
    def test_elf_overlay_exact(self):
        with open(os.path.join(BENCH, "target"), "rb") as fh:
            elf = fh.read()
        clean = self._inspect(elf, "elf")
        self.assertEqual(clean["format"], "ELF64")
        self.assertEqual(clean["slack_type"], "CLEAN_EXACT_EOF")
        self.assertEqual(clean["structural_end_offset"], len(elf))
        over = self._inspect(elf + b"OVERLAYMARKER" * 2 + b"12345678901", "elf2")
        self.assertEqual(over["slack_bytes_count"], 37)
        self.assertEqual(over["slack_offset"], len(elf))
        self.assertEqual(over["slack_type"], "UNMAPPED_ELF_OVERLAY")
        trunc = self._inspect(elf[:-100], "elf3")
        self.assertTrue(trunc["is_truncated"])
        self.assertEqual(trunc["missing_bytes_count"], 100)

    def test_pe_zero_sections_overlay(self):
        res = self._inspect(_craft_pe(nsec=0, total=0x300), "pe0.exe")
        self.assertTrue(res["has_trailing_slack"])
        self.assertEqual(res["slack_bytes_count"], 0x300 - 392)

    def test_pe_raw_ptr_zero_invents_no_section_end(self):
        res = self._inspect(_craft_pe(raw_ptr=0, raw_size=0x200, total=0x300), "peb.exe")
        self.assertEqual(res["sections"][0]["raw_end"], 0)
        self.assertEqual(res["max_section_end_offset"], 432)  # headers end

    def test_pe_nonzero_gap_marker_detected(self):
        pe = bytearray(_craft_pe(raw_ptr=0x400, raw_size=0x10, total=0x410))
        pe[0x300:0x30D] = b"HIDDENMARKER!"
        res = self._inspect(bytes(pe), "peg.exe")
        self.assertEqual(res["slack_type"], "PE_UNMAPPED_GAP_SLACK")
        self.assertGreaterEqual(res["nonzero_gap_bytes_sampled"], 13)

    def test_generic_never_clean_eof(self):
        res = self._inspect(b"\x01\x02\x03\x04" * 16)
        self.assertEqual(res["slack_type"], "UNKNOWN_STRUCTURE_NO_EOF_BOUNDARY")
        self.assertFalse(res["slack_determinable"])


class TestDiffGroundTruth(unittest.TestCase):
    @unittest.skipUnless(os.path.isfile(os.path.join(BENCH, "target")), "bench absent")
    def test_elf_vs_stripped_elf(self):
        from pe_deep_forensics import SemanticBinaryDiffer
        res = SemanticBinaryDiffer().diff_pe_binaries(
            os.path.join(BENCH, "target"), os.path.join(BENCH, "target_stripped"))
        self.assertEqual(res["diff_mode"], "ELF_STRUCTURAL")
        self.assertEqual(sorted(res["sections_diff"]["sections_removed"]), [".strtab", ".symtab"])
        self.assertEqual(res["sections_diff"]["sections_added"], [])
        self.assertEqual(res["size_delta"], 14472 - 16136)
        self.assertTrue(res["is_stripped_target"])
        self.assertFalse(res["is_stripped_baseline"])
        self.assertEqual(res["needed_libraries_diff"]["jaccard_similarity"], 1.0)

    @unittest.skipUnless(os.path.isfile(os.path.join(BENCH, "target.exe")), "bench absent")
    def test_elf_vs_pe_labels_honest(self):
        from pe_deep_forensics import SemanticBinaryDiffer
        with self.assertRaises(ValueError) as ctx:
            SemanticBinaryDiffer().diff_pe_binaries(
                os.path.join(BENCH, "target"), os.path.join(BENCH, "target.exe"))
        self.assertIn("baseline=ELF, target=PE", str(ctx.exception))

    def test_identical_invalid_mz_is_identical_bytes(self):
        from pe_deep_forensics import SemanticBinaryDiffer
        with tempfile.TemporaryDirectory() as td:
            a = _write(td, "a.exe", b"MZ" + bytes(200))
            b = _write(td, "b.exe", b"MZ" + bytes(200))
            res = SemanticBinaryDiffer().diff_pe_binaries(a, b)
        self.assertTrue(res["identical_sha256"])
        self.assertEqual(res["format"], "MZ (invalid PE)")


class TestCrashGroundTruth(unittest.TestCase):
    def test_streamless_mdmp_is_error_not_success(self):
        from windows_intelligence.runtime_telemetry.minidump_parser import MiniDumpParser
        from windows_intelligence.runtime_telemetry.crash_rca_engine import CrashRootCauseAnalyzer
        data = b"MDMP" + struct.pack("<IIIII", 0, 1, 32, 0, 0) + bytes(8) + struct.pack("<III", 6, 16, 9999)
        with tempfile.TemporaryDirectory() as td:
            p = _write(td, "x.dmp", data)
            parsed = MiniDumpParser.parse_minidump(p)
            rca = CrashRootCauseAnalyzer.analyze_crash(p)
        self.assertEqual(parsed["status"], "error")
        self.assertEqual(len(parsed["streams_rejected"]), 1)
        self.assertEqual(rca["status"], "error")

    def test_garbage_and_truncated_never_fabricate(self):
        from windows_intelligence.runtime_telemetry.crash_rca_engine import CrashRootCauseAnalyzer
        with tempfile.TemporaryDirectory() as td:
            for name, data in (("g.dmp", b"not a dump" * 10), ("t.dmp", b"MDMP" + bytes(10))):
                rca = CrashRootCauseAnalyzer.analyze_crash(_write(td, name, data))
                self.assertEqual(rca["status"], "error", name)
                self.assertNotIn("root_cause_classification", rca)

    def test_no_exception_record_is_incomplete(self):
        from windows_intelligence.runtime_telemetry.crash_rca_engine import CrashRootCauseAnalyzer
        rca = CrashRootCauseAnalyzer.analyze_crash({"status": "success"})
        self.assertEqual(rca["status"], "incomplete")
        self.assertEqual(rca["root_cause_classification"], "UNKNOWN_NO_EXCEPTION_RECORD")
        self.assertEqual(rca["confidence"], "NONE")

    def test_unknown_code_poison_target_no_fabricated_uaf(self):
        from windows_intelligence.runtime_telemetry.crash_rca_engine import CrashRootCauseAnalyzer
        rca = CrashRootCauseAnalyzer.analyze_crash({
            "status": "success",
            "exception_info": {"exception_code": "0xdeadbeef",
                               "access_violation_details": {"access_type": "READ",
                                                            "target_virtual_address": "0xcccccccccccccccc"}}})
        self.assertEqual(rca["root_cause_classification"], "UNKNOWN_EXCEPTION_CODE")

    def test_real_av_null_still_classified(self):
        from windows_intelligence.runtime_telemetry.crash_rca_engine import CrashRootCauseAnalyzer
        rca = CrashRootCauseAnalyzer.analyze_crash({
            "status": "success",
            "exception_info": {"exception_code": "0xc0000005",
                               "access_violation_details": {"access_type": "READ",
                                                            "target_virtual_address": "0x10"}}})
        self.assertEqual(rca["root_cause_classification"], "PROBABLE_NULL_POINTER_DEREFERENCE")


class TestCPythonGroundTruth(unittest.TestCase):
    def test_own_process_planted_objects(self):
        from windows_intelligence.runtime_telemetry.cpython_memory_forensics import CPythonMemoryForensics
        planted_str = "BINTRA_PLANTED_MARKER_2026_xyz"
        planted_int = 12345678901234567890
        key = "bintra_planted_key_2026"
        planted_dict = {key: 111, "beta": 222}
        s = CPythonMemoryForensics.inspect_live_process(os.getpid(), id(planted_str), "pyascii")
        self.assertEqual(s["cpython_object"]["value_preview"], planted_str)
        self.assertEqual(s["cpython_object"]["ob_type_ptr"], hex(id(str)))
        n = CPythonMemoryForensics.inspect_live_process(os.getpid(), id(planted_int), "pylong")
        self.assertEqual(n["cpython_object"]["decoded_value"], planted_int)
        d = CPythonMemoryForensics.inspect_live_process(os.getpid(), id(planted_dict), "pydict")
        obj = d["cpython_object"]
        self.assertEqual(obj["ma_used"], 2)
        entries = obj["keys_table"]["entries_parsed"]
        self.assertEqual(obj["keys_table"]["entry_size_bytes"], 16)  # dk_kind=1 unicode
        self.assertIn(hex(id(key)), [e["me_key_ptr"] for e in entries])
        self.assertIn(hex(id(111)), [e["me_value_ptr"] for e in entries])
        # raw-buffer path agrees with live path
        raw = ctypes.string_at(id(planted_str), 128)
        self.assertEqual(CPythonMemoryForensics.inspect_pyascii_buffer(raw)["value_preview"], planted_str)

    def test_garbage_buffers_invalid_not_ok(self):
        from windows_intelligence.runtime_telemetry.cpython_memory_forensics import CPythonMemoryForensics as C
        self.assertEqual(C.inspect_pyascii_buffer(bytes(range(64)))["status"], "invalid")
        bad_sign = C.inspect_pylong_buffer(struct.pack("<qQQI", 1, 0x1000, (1 << 3) | 3, 42), python_version=(3, 12))
        self.assertEqual(bad_sign["status"], "invalid")
        self.assertIsNone(bad_sign["decoded_value"])
        trunc = C.inspect_pylong_buffer(struct.pack("<qQQI", 1, 0x1000, 100 << 3, 42), python_version=(3, 12))
        self.assertEqual(trunc["status"], "invalid")
        self.assertIsNone(trunc["decoded_value"])  # was silently 0
        neg = C.inspect_pydict_buffer(struct.pack("<qQqQQQ", 1, 0x1000, -3, 0, 0x4000, 0))
        self.assertEqual(neg["status"], "invalid")


class TestSensoryGroundTruth(unittest.TestCase):
    @unittest.skipUnless(os.path.isfile(os.path.join(BENCH, "target")), "bench absent")
    def test_elf_measured_from_text_not_header(self):
        from binary_neural_engine import SensoryCortex
        r = SensoryCortex.evaluate_all_senses(file_path=os.path.join(BENCH, "target"))
        self.assertEqual(r["code_sample_source"], "elf_section:.text")
        self.assertTrue(r["senses"]["discriminative_taste"]["telemetry"]["sample_classified_as_valid_code"])
        self.assertTrue(r["senses"]["spatial_sense"]["telemetry"]["vaddr_offset_roundtrip_exact"])
        self.assertEqual(r["capability_counts"]["registry_senses"], 10)
        self.assertEqual(r["measured_senses_count"], 8)
        self.assertFalse(r["senses"]["active_touch"]["measured"])
        self.assertEqual(r["capability_counts"]["active_touch_claimed_operations"], 7)
        self.assertEqual(r["capability_counts"]["active_touch_measured_on_input"], 0)

    def test_synthetic_default_measures_nothing(self):
        from binary_neural_engine import SensoryCortex
        r = SensoryCortex.evaluate_all_senses()
        self.assertEqual(r["input_kind"], "synthetic_default")
        self.assertEqual(r["measured_senses_count"], 0)
        self.assertEqual(r["active_senses_count"], 10)  # claimed, declared static

    def test_garbage_file_measured_less_than_claimed(self):
        from binary_neural_engine import SensoryCortex
        with tempfile.TemporaryDirectory() as td:
            r = SensoryCortex.evaluate_all_senses(file_path=_write(td, "g.bin", b"\xff" * 64))
        self.assertLess(r["measured_senses_count"], r["active_senses_count"])
        self.assertFalse(r["senses"]["analytical_vision"]["measured"])
        self.assertFalse(r["senses"]["discriminative_taste"]["measured"])


if __name__ == "__main__":
    unittest.main()
