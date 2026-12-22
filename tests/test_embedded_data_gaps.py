# -*- coding: utf-8 -*-
"""Guard tests for the five gaps measured 2026-12-21 (binary/ECU bench).

Without-BINTRA scored 17/17 vs BINTRA 14.5/17: XOR string, S-box,
sub-section entropy, opaque predicate, checksum validation.
"""
import os
import random
import struct
import tempfile
import unittest
import zlib

from embedded_data_audit import (
    audit_embedded_data, checksum_records, ecu_container,
    entropy_regions, permutation_tables, xor_strings,
)
from binary_neural_engine import ContinuousDeobfuscator
from binary_inspector import BinaryFormatInspector


class TestEmbeddedDataGaps(unittest.TestCase):
    def test_xor_string_recovered_ranked_first(self):
        secret = b"CALIBRATION-KEY-TEST1234"
        enc = bytes(b ^ 0x22 for b in secret)
        data = b"\x00" * 64 + enc + b"\x00" * 64
        hits = xor_strings(data)
        self.assertTrue(hits)
        self.assertIn(secret.decode(), hits[0]["plaintext_candidate"])
        self.assertEqual(hits[0]["xor_key"], 0x22)

    def test_plain_text_not_reported_as_xor(self):
        data = b"register_tm_clones finalize strcmp libc " * 4
        for hit in xor_strings(data):
            self.assertNotIn("REGISTER", hit["plaintext_candidate"].upper()
                             .replace("TMCLONE", "X"))

    def test_permutation_table_exact_offset(self):
        rng = random.Random(7)
        sbox = list(range(256)); rng.shuffle(sbox)
        data = b"\x00" * 100 + bytes(sbox) + b"\x00" * 100
        hits = permutation_tables(data)
        self.assertEqual([h["offset"] for h in hits], [100])

    def test_entropy_region_localizes_blob(self):
        rng = random.Random(11)
        blob = bytes(rng.randrange(256) for _ in range(4096))
        data = b"\x00" * 2048 + blob + b"\x00" * 2048
        regions = entropy_regions(data)
        self.assertTrue(regions)
        best = max(regions, key=lambda r: r["size"])
        self.assertLessEqual(abs(best["offset"] - 2048), 512)
        self.assertGreaterEqual(best["size"], 3072)
        self.assertGreater(best["entropy"], 7.5)

    def test_checksum_records_validated_and_sibling_invalid(self):
        def record(body, bad=False):
            crc = zlib.crc32(body) & 0xFFFFFFFF
            if bad:
                crc ^= 0xFF
            return b"HDR!" + b"\x00" * 70 + body + struct.pack("<I", crc)
        data = record(b"A" * 512) + record(b"B" * 288, bad=True) \
            + record(b"C" * 128)
        result = checksum_records(data)
        self.assertEqual(len(result["validated"]), 2)
        self.assertEqual(len(result["invalid_candidates"]), 1)

    def test_ecu_container_patterns_and_crc(self):
        fuel = [[900 + 10 * r + c for c in range(16)] for r in range(16)]
        fuel[5][11] += 1400
        for r in range(10, 14):
            for c in range(10, 14):
                fuel[r][c] = 2050
        body = struct.pack("<256H", *[v for row in fuel for v in row])
        data = b"ECUMAP01" + struct.pack("<HHI", 1, 1, 0)
        data += struct.pack("<4sHHBB", b"FUEL", 16, 16, 2, 0)
        data += struct.pack("<16H", *[800 + 400 * i for i in range(16)])
        data += struct.pack("<16H", *[10 + 6 * i for i in range(16)])
        data += body + struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)
        ecu = ecu_container(data)
        self.assertIsNotNone(ecu)
        m = ecu["maps"][0]
        self.assertTrue(m["crc32_valid"])
        self.assertEqual(m["patterns"]["spikes"][0]["row"], 5)
        self.assertEqual(m["patterns"]["spikes"][0]["col"], 11)
        self.assertEqual(m["patterns"]["plateaus"][0]["value"], 2050)

    def test_algebraic_opaque_predicate(self):
        # mov [rsp-4],edi; mov eax,[rsp-4]; mov ecx,[rsp-4];
        # mov edx,[rsp-4]; imul eax,ecx; add edx,eax -> wait, add eax,edx
        code = bytes.fromhex(
            "897c24fc" "8b4424fc" "8b4c24fc" "8b5424fc"
            "0fafc1" "01d0" "a801" "0f45c7" "c3")
        findings = ContinuousDeobfuscator.analyze_opaque_predicates(
            code, is_64bit=True)
        parity = [f for f in findings if "x*x" in f["zeroing_instruction"]]
        self.assertEqual(len(parity), 1)
        self.assertEqual(parity[0]["type"], "OPAQUE_PREDICATE_ALWAYS_FALSE")

    def test_no_parity_claim_without_same_origin(self):
        # imul eax,ecx with unrelated origins, add edx,eax, test, cmovne:
        # x*y+z parity is not decided, nothing may be reported.
        code = bytes.fromhex("0fafc1" "01d0" "a801" "0f45c7" "c3")
        findings = ContinuousDeobfuscator.analyze_opaque_predicates(
            code, is_64bit=True)
        self.assertEqual(
            [f for f in findings if "x*x" in f["zeroing_instruction"]], [])

    def test_mutated_operand_breaks_parity_origin(self):
        # mov eax,edx; imul eax,edx; add edx,1; add eax,edx; test al,1; je
        # x*x+(x+1) is always odd: JE is never taken, and the local
        # detector must not claim x*x+x evenness for the mutated operand.
        code = bytes.fromhex("89d00fafc283c20101d0a8017401")
        findings = ContinuousDeobfuscator.analyze_opaque_predicates(
            code, is_64bit=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"],
                         "OPAQUE_PREDICATE_ALWAYS_FALSE")

    def test_same_predicate_counted_once_across_detectors(self):
        # mov eax,edx; imul eax,edx; add eax,edx; test al,1; je
        # Both parity detectors see this branch; it counts once.
        code = bytes.fromhex("89d00fafc201d0a8017401")
        findings = ContinuousDeobfuscator.analyze_opaque_predicates(
            code, is_64bit=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["type"],
                         "OPAQUE_PREDICATE_ALWAYS_TRUE")

    def test_inspect_includes_embedded_data(self):
        secret = b"CALIBRATION-KEY-TEST1234"
        data = b"\x7fELF" + b"\x00" * 60 + bytes(b ^ 0x22 for b in secret)
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(data)
            path = fh.name
        try:
            info = BinaryFormatInspector.inspect(path)
            self.assertIn("embedded_data", info)
            self.assertGreaterEqual(info["embedded_data"]["findings_count"], 1)
        finally:
            os.unlink(path)

    def test_findings_count_includes_calibration_container(self):
        # Regression: a calibration file with a corrupt map reported
        # findings_count 0 because only generic detectors were counted.
        body = struct.pack("<16H", *range(16))
        data = b"ECUMAP01" + struct.pack("<HHI", 1, 1, 0)
        data += struct.pack("<4sHHBB", b"FUEL", 4, 4, 2, 0)
        data += struct.pack("<4H", 800, 1200, 1600, 2000)
        data += struct.pack("<4H", 10, 20, 30, 40)
        bad_crc = (zlib.crc32(body) ^ 0xFF) & 0xFFFFFFFF
        data += body + struct.pack("<I", bad_crc)
        result = audit_embedded_data(data)
        self.assertIn("calibration_container", result)
        self.assertGreaterEqual(result["findings_count"], 2)

    def test_audit_declares_bounds(self):
        result = audit_embedded_data(b"\x00" * 100)
        self.assertEqual(result["scanned_bytes"], 100)
        self.assertFalse(result["truncated"])


if __name__ == "__main__":
    unittest.main()
