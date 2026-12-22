# -*- coding: utf-8 -*-
"""Cycle-3 (phase 4, area A) ground-truth regressions: match / binary-diff /
deobfuscate / py-bytecode.

Each defect was proven against known ground truth on 2026-12-17 before fixing:
1. match: bench compute_checksum vs classify_score (unrelated functions from
   target.c, exact bytes below) scored histogram cosine 0.9892 and was
   declared a HIGH-confidence semantic match. Mnemonic cosine is 0.698.
2. match fallback (no Capstone): classify_score vs itself scored 0.0
   "insufficient valid instructions" because ENDBR64 (F3 0F 1E FA), SETcc
   (0F 9F) and MOVZX (0F B6) were misdecoded as invalid bytes.
3. py-bytecode compare: changing a literal constant (5381 -> 5382, or
   424242 -> 999) reported matched_identical for every function, because the
   WL-CFG hash covers opcode topology only. Same-named methods of different
   classes also collapsed into one dict entry, hiding changes.
4. binary-diff: an ELF diffed against itself raised "missing MZ header"
   instead of the deterministic identical-bytes result.
"""
import os
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

# Exact bytes from bench/target (nm -S: compute_checksum 0x1169+0x2e,
# classify_score 0x1197+0x25, decode_secret 0x11bc+0x62, main 0x121e+0x88).
CHECKSUM_HEX = (
    "f30f1efa0fb61784d2741db80515000089c1c1e10501c84883c701"
    "0fb6d201d00fb61784d275e9c3b805150000c3"
)
CLASSIFY_HEX = "f30f1efa85ff7817b80100000083ff317e1283ff590f9fc00fb6c083c002c3b8ffffffffc3"
DECODE_HEX = (
    "f30f1efa4883ec1864488b042528000000488944240831c0c74424022a1f3d22"
    "66c74424063500b82a000000ba0000000083f05a8804174883c2010fb6441402"
    "84c075edc6470500488b44240864482b04252800000075054883c418c3e842feffff"
)
MAIN_HEX = (
    "f30f1efa415455534883ec5089fb64488b042528000000488944244831c04889e5"
    "4889efe875ffffff8d3c9b01ffe846ffffff89c34c8d25ae0d00004c89e7e807ff"
    "ffff89c14989e94189d84c89e2488d35b40d0000bf02000000b800000000e8edfd"
    "ffff488b44244864482b042528000000750eb8000000004883c4505b5d415cc3"
)


class TestMatchGroundTruth(unittest.TestCase):
    def test_distinct_known_functions_are_not_semantic_match(self):
        from binary_neural_engine import SemanticFunctionMatcher
        res = SemanticFunctionMatcher.match_functions(CHECKSUM_HEX, CLASSIFY_HEX)
        # Histogram similarity really is high; the verdict must not follow it.
        self.assertGreater(res["cosine_similarity"], 0.90)
        self.assertLess(res["mnemonic_cosine_similarity"], 0.72)
        self.assertFalse(res["is_semantic_match"])
        self.assertEqual(res["confidence"], "LOW / DIVERGENT_MNEMONICS")

    def test_self_match_is_exact(self):
        from binary_neural_engine import SemanticFunctionMatcher
        for hx in (CHECKSUM_HEX, CLASSIFY_HEX, DECODE_HEX, MAIN_HEX):
            res = SemanticFunctionMatcher.match_functions(hx, hx)
            self.assertEqual(res["cosine_similarity"], 1.0)
            self.assertTrue(res["is_semantic_match"])

    def test_immediate_mutant_still_matches(self):
        # classify_score with cmp edi,0x31 -> cmp edi,0x32: same instructions.
        from binary_neural_engine import SemanticFunctionMatcher
        mutant = CLASSIFY_HEX.replace("83ff31", "83ff32")
        res = SemanticFunctionMatcher.match_functions(CLASSIFY_HEX, mutant)
        self.assertTrue(res["is_semantic_match"])

    def test_true_pairs_still_match(self):
        from binary_neural_engine import SemanticFunctionMatcher
        inc = SemanticFunctionMatcher.match_functions(
            "55 48 89 e5 89 7d fc 8b 45 fc 83 c0 01 5d c3",
            "55 48 89 e5 8d 47 01 5d c3",
        )
        self.assertTrue(inc["is_semantic_match"])
        add = SemanticFunctionMatcher.match_functions("01f789f8c3", "0000010bc0035fd6")
        self.assertTrue(add["is_semantic_match"])

    def test_fallback_decoder_handles_endbr_setcc_movzx(self):
        # Without Capstone the fallback must still vectorize a real CET
        # function; identical input must not score 0.0 / NO MATCH.
        import binary_neural_engine as engine
        original = engine.HAS_CAPSTONE
        engine.HAS_CAPSTONE = False
        try:
            res = engine.SemanticFunctionMatcher.match_functions(CLASSIFY_HEX, CLASSIFY_HEX)
        finally:
            engine.HAS_CAPSTONE = original
        self.assertEqual(res["cosine_similarity"], 1.0)
        self.assertTrue(res["is_semantic_match"])


class TestDeobfuscateGroundTruth(unittest.TestCase):
    def test_known_opaque_and_non_opaque_patterns(self):
        from binary_neural_engine import ContinuousDeobfuscator
        cases = [
            ("31c074029090c3", 1),   # xor eax,eax; je  -> always taken
            ("31c075029090c3", 1),   # xor eax,eax; jne -> never taken
            ("31c874029090c3", 0),   # xor eax,ecx; je  -> unknown
            ("85c074029090c3", 0),   # test eax,eax; je -> unknown
            ("b831c074029090c3", 0),  # pattern bytes inside a mov immediate
            ("90909090c3", 0),       # nops; ret
        ]
        for hx, expected in cases:
            res = ContinuousDeobfuscator.deobfuscate_cfg(bytes.fromhex(hx))
            self.assertEqual(res["opaque_predicates_detected"], expected, hx)


KNOWN_PY = '''\
MARKER = "BINTRA_GROUND_TRUTH_MARKER_2026"
CONSTANT_X = 424242
def compute_checksum_py(s):
    h = 5381
    for ch in s:
        h = h * 33 + ord(ch)
    return h
def classify_score_py(x):
    if x < 0:
        return -1
    if x < 50:
        return 1
    return 3
class Widget:
    def method_alpha(self, v):
        return v + CONSTANT_X
'''


class TestPyBytecodeGroundTruth(unittest.TestCase):
    def _compare(self, src_a, src_b):
        from python_intelligence import PythonBytecodeAnalyzer
        with tempfile.TemporaryDirectory() as td:
            pa = os.path.join(td, "a.py")
            pb = os.path.join(td, "b.py")
            with open(pa, "w", encoding="utf-8") as f:
                f.write(src_a)
            with open(pb, "w", encoding="utf-8") as f:
                f.write(src_b)
            return PythonBytecodeAnalyzer.compare_bytecode(pa, pb)

    def test_analyze_lists_known_functions_and_constants(self):
        from python_intelligence import PythonBytecodeAnalyzer
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "known.py")
            with open(path, "w", encoding="utf-8") as f:
                f.write(KNOWN_PY)
            res = PythonBytecodeAnalyzer.analyze_file(path)
        names = {f["name"] for f in res["functions"]}
        self.assertTrue(
            {"<module>", "compute_checksum_py", "classify_score_py",
             "Widget", "method_alpha"} <= names
        )
        blob = str(res)
        self.assertIn("BINTRA_GROUND_TRUTH_MARKER_2026", blob)
        self.assertIn("424242", blob)

    def test_constant_only_change_is_modified(self):
        diff = self._compare(KNOWN_PY, KNOWN_PY.replace("h = 5381", "h = 5382"))
        self.assertEqual(diff["modified_count"], 1)
        self.assertEqual(diff["modified_functions"][0]["name"], "compute_checksum_py")

    def test_module_constant_change_is_modified(self):
        diff = self._compare(KNOWN_PY, KNOWN_PY.replace("424242", "999"))
        self.assertEqual(diff["modified_count"], 1)
        self.assertEqual(diff["modified_functions"][0]["name"], "<module>")

    def test_same_named_methods_do_not_collapse(self):
        src_a = "class A:\n    def run(self):\n        return 111\n" \
                "class B:\n    def run(self):\n        return 222\n"
        diff = self._compare(src_a, src_a.replace("return 111", "return 999"))
        self.assertEqual(diff["modified_count"], 1)
        self.assertEqual(diff["modified_functions"][0]["name"], "A.run")

    def test_identical_source_has_no_modifications(self):
        diff = self._compare(KNOWN_PY, KNOWN_PY)
        self.assertEqual(diff["modified_count"], 0)
        self.assertEqual(diff["added_functions"], [])
        self.assertEqual(diff["removed_functions"], [])


class TestBinaryDiffGroundTruth(unittest.TestCase):
    def _write(self, td, name, data):
        path = os.path.join(td, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_identical_elf_is_no_difference(self):
        from pe_deep_forensics import SemanticBinaryDiffer
        elf = b"\x7fELF" + bytes(512)
        with tempfile.TemporaryDirectory() as td:
            a = self._write(td, "a", elf)
            b = self._write(td, "b", elf)
            res = SemanticBinaryDiffer().diff_pe_binaries(a, b)
        self.assertEqual(res["status"], "ok")
        self.assertTrue(res["identical_sha256"])
        self.assertEqual(res["pe_semantic_similarity"], 1.0)
        self.assertEqual(res["sections_diff"]["sections_added"], [])
        self.assertEqual(res["sections_diff"]["sections_removed"], [])
        self.assertEqual(res["functions_diff"]["modified_functions_count"], 0)

    def test_differing_elf_structural_diff(self):
        # Cycle 4 superseded the cycle-3 "ELF diff unsupported" behaviour:
        # ELF-vs-ELF now gets a declared structural diff (see
        # tests/test_cycle4_forensics.py for bench ground truth).
        from pe_deep_forensics import SemanticBinaryDiffer
        with tempfile.TemporaryDirectory() as td:
            a = self._write(td, "a", b"\x7fELF" + bytes(512))
            b = self._write(td, "b", b"\x7fELF" + bytes(256))
            res = SemanticBinaryDiffer().diff_pe_binaries(a, b)
        self.assertEqual(res["diff_mode"], "ELF_STRUCTURAL")
        self.assertFalse(res["identical_sha256"])


if __name__ == "__main__":
    unittest.main()
