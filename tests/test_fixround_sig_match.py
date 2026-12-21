# -*- coding: utf-8 -*-
"""Fix round A ground-truth regressions (2026-12-17).

1. Direct sig-verify marked scripts UNSIGNED outside triage: /usr/bin/git
   (#!/bin/bash -p wrapper) and a Python script both returned UNSIGNED +
   UNSIGNED_BINARY_SURVEILLANCE_RECOMMENDED, while triage patched the same
   files to NOT_APPLICABLE_NON_PE afterwards. The verdict now lives in
   WindowsSignatureIntelligence.verify_file with the interpreter declared;
   ELF stays NOT_APPLICABLE_ELF, unsigned PE stays UNSIGNED, and .ps1 is
   deliberately not exempted (Authenticode does sign PowerShell scripts).
   sig-audit counted ELF/script as untrusted_or_expired; it now has a
   not_applicable bucket.

2. Match LCS-Dice threshold calibration on bench/target.c compiled
   -O0/-O2/stripped (bench/match-corpus/scores.json, gcc 13.3): false pairs
   max 0.642 (30 unique), same-opt true variant 0.774 (audit area 4),
   cross-opt (-O0 vs -O2) true pairs 0.375-0.605 overlapping false pairs
   entirely. Data does not support moving 0.72; the fixtures below pin the
   measured behavior, including the declared cross-opt limitation.
"""
import os
import struct
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


def _minimal_unsigned_pe():
    pe = bytearray(1024)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", pe, 0x84 + 20, 0x20B)
    struct.pack_into("<I", pe, 0x84 + 20 + 108, 16)
    return bytes(pe)


class TestSigVerifyScripts(unittest.TestCase):
    def _verify(self, td, name, data):
        from windows_intelligence.signature_intelligence import (
            WindowsSignatureIntelligence)
        path = os.path.join(td, name)
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(path, mode) as f:
            f.write(data)
        return WindowsSignatureIntelligence.verify_file(path)

    def test_bash_script_not_applicable_with_interpreter(self):
        with tempfile.TemporaryDirectory() as td:
            res = self._verify(td, "git", "#!/bin/bash -p\necho hi\n")
        self.assertEqual(res["trust_status"], "NOT_APPLICABLE_NON_PE")
        self.assertEqual(res["format"], "SCRIPT")
        self.assertEqual(res["interpreter"], "/bin/bash -p")
        self.assertEqual(res["interpreter_source"], "shebang")
        self.assertEqual(res["risk_flags"], [])
        self.assertFalse(res["is_signed"])
        self.assertFalse(res["is_verified"])
        self.assertFalse(res["signature_present"])

    def test_python_shebang_and_bare_py_not_applicable(self):
        with tempfile.TemporaryDirectory() as td:
            shebang = self._verify(td, "tool", "#!/usr/bin/env python3\nprint(1)\n")
            bare = self._verify(td, "bare.py", "x = 1\n")  # < 64 bytes too
        self.assertEqual(shebang["trust_status"], "NOT_APPLICABLE_NON_PE")
        self.assertEqual(shebang["format"], "PYTHON_SOURCE")
        self.assertEqual(shebang["interpreter"], "/usr/bin/env python3")
        self.assertEqual(shebang["interpreter_source"], "shebang")
        self.assertEqual(bare["trust_status"], "NOT_APPLICABLE_NON_PE")
        self.assertEqual(bare["format"], "PYTHON_SOURCE")
        self.assertEqual(bare["interpreter"], "python")
        self.assertEqual(bare["interpreter_source"], "extension")
        self.assertEqual(bare["risk_flags"], [])

    def test_elf_and_unsigned_pe_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            elf = self._verify(td, "prog", b"\x7fELF" + b"\x00" * 124)
            pe = self._verify(td, "prog.exe", _minimal_unsigned_pe())
            # A PE wearing a .py name still gets its real check (MZ first).
            disguised = self._verify(td, "prog.py", _minimal_unsigned_pe())
        self.assertEqual(elf["trust_status"], "NOT_APPLICABLE_ELF")
        self.assertEqual(elf["risk_flags"], [])
        self.assertEqual(pe["trust_status"], "UNSIGNED")
        self.assertIn("UNSIGNED_BINARY_SURVEILLANCE_RECOMMENDED", pe["risk_flags"])
        self.assertEqual(disguised["trust_status"], "UNSIGNED")

    def test_powershell_not_exempted(self):
        # Authenticode signs .ps1; claiming not-applicable would be false.
        with tempfile.TemporaryDirectory() as td:
            res = self._verify(td, "job.ps1", "Write-Host 'hi'\n" * 8)
        self.assertNotEqual(res["trust_status"], "NOT_APPLICABLE_NON_PE")

    def test_sig_audit_counts_not_applicable_separately(self):
        from windows_intelligence.signature_intelligence import (
            WindowsSignatureIntelligence)
        with tempfile.TemporaryDirectory() as td:
            for name, data in (("a.sh", "#!/bin/sh\necho hi\n"),
                               ("b.py", "x = 1\n")):
                with open(os.path.join(td, name), "w") as f:
                    f.write(data)
            with open(os.path.join(td, "c.bin"), "wb") as f:
                f.write(b"\x7fELF" + b"\x00" * 124)
            with open(os.path.join(td, "d.exe"), "wb") as f:
                f.write(_minimal_unsigned_pe())
            audit = WindowsSignatureIntelligence.audit_directory(td, pattern="*")
        m = audit["metrics"]
        self.assertEqual(m["total_scanned"], 4)
        self.assertEqual(m["not_applicable"], 3)
        self.assertEqual(m["unsigned"], 1)
        self.assertEqual(m["untrusted_or_expired"], 0)


# Corpus fixtures: bench/match-corpus/scores.json slices (gcc 13.3, target.c).
CHECKSUM_O2 = ("f30f1efa0fb617b80515000084d2741889c14883c701c1e105"
               "01c801d00fb61784d275ecc30f1f00c3")
DECODE_O2 = ("f30f1efa4883ec1831d264488b042528000000488944240831c0c74424022a1f3d22"
             "b835000000488d4c24026689442406b82a000000662e0f1f84000000000083f05a880417"
             "4883c2010fb6041184c075eec6470500488b44240864482b04252800000075054883c418c3"
             "e8a0fdffff")
MAIN_O2 = ("f30f1efa555389fb4883ec5864488b042528000000488944244831c04889e54889ef"
           "e8a90100008d3c9b488d35570f00004989e901ffe8650100004889f74189c0e82a010000"
           "4889f2bf02000000488d35530f000089c131c0e892ffffff488b44244864482b042528000000"
           "75094883c45831c05b5dc3e864ffffff")
MAIN_O0 = ("f30f1efa554889e5534883ec68897d9c4889759064488b042528000000488945e831c0"
           "488d45a04889c7e848ffffff8b559c89d0c1e00201d001c089c7e8fcfeffff89c3488b05532d0000"
           "4889c7e8a4feffff89c2488b05422d0000488d4da04989c889d94889c6488d05470d00004889c7"
           "b800000000e882fdffffb800000000488b55e864482b1425280000007405e859fdffff488b5df8c9c3")


class TestMatchThresholdCalibration(unittest.TestCase):
    def test_threshold_value_pinned_to_calibration(self):
        from binary_neural_engine import SemanticFunctionMatcher
        self.assertEqual(SemanticFunctionMatcher.SEQUENCE_DICE_THRESHOLD, 0.72)

    def test_corpus_false_pair_below_threshold_rejected(self):
        # decode_secret vs main, both -O2: dice 0.6102, the kind of false
        # pair the gate exists to reject despite histogram 0.9129.
        from binary_neural_engine import SemanticFunctionMatcher
        res = SemanticFunctionMatcher.match_functions(DECODE_O2, MAIN_O2)
        self.assertAlmostEqual(res["mnemonic_sequence_dice"], 0.6102, places=3)
        self.assertLess(res["mnemonic_sequence_dice"],
                        SemanticFunctionMatcher.SEQUENCE_DICE_THRESHOLD)
        self.assertFalse(res["is_semantic_match"])
        self.assertEqual(res["confidence"], "LOW / DIVERGENT_SEQUENCE")

    def test_corpus_cross_opt_true_pair_declared_limitation(self):
        # main -O0 vs -O2 is the same function, dice 0.6053: below the gate
        # and overlapping the false distribution. Pinned as a known
        # limitation so a future threshold change must re-measure, not drift.
        from binary_neural_engine import SemanticFunctionMatcher
        res = SemanticFunctionMatcher.match_functions(MAIN_O0, MAIN_O2)
        self.assertAlmostEqual(res["mnemonic_sequence_dice"], 0.6053, places=3)
        self.assertFalse(res["is_semantic_match"])

    def test_corpus_identical_stripped_pair_matches(self):
        from binary_neural_engine import SemanticFunctionMatcher
        res = SemanticFunctionMatcher.match_functions(CHECKSUM_O2, CHECKSUM_O2)
        self.assertEqual(res["mnemonic_sequence_dice"], 1.0)
        self.assertTrue(res["is_semantic_match"])

    def test_lcs_dice_synthetic_exact_values(self):
        # inc eax = ff c0, dec eax = ff c8; 12 insns each side (>= gate floor).
        from binary_neural_engine import SemanticFunctionMatcher
        inc, dec = bytes.fromhex("ffc0"), bytes.fromhex("ffc8")
        dice = SemanticFunctionMatcher._mnemonic_sequence_dice
        self.assertEqual(dice(inc * 12, dec * 12), 0.0)
        self.assertAlmostEqual(dice((inc + dec) * 6, inc * 12), 0.5)
        self.assertEqual(dice(inc * 12, inc * 12), 1.0)
        self.assertIsNone(dice(inc * 11, inc * 12))  # below 12-insn floor


if __name__ == "__main__":
    unittest.main()
