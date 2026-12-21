# -*- coding: utf-8 -*-
"""Audit areas 3+4 ground-truth regressions (2026-12-17).

Environment binaries + workspace Python artifacts, each defect proven
against known ground truth before fixing:
1. /usr/bin/git is a ``#!/bin/bash -p`` wrapper script (9,768 B): inspect
   said RAW_BINARY, triage partial_success (pe_deep "missing MZ header"),
   signature UNSIGNED + surveillance heuristic, deobfuscation disassembled
   the shell text as x86 with status ok. Same UNSIGNED/deobf/pdata noise
   for every workspace .py file (sampler.py etc.).
2. sampler.py ``from . import wavio`` recorded imports=["", ...].
3. py-bytecode: typing_extensions.py has 287 code objects; default
   limit=50 reported status ok and total_* over 50 only, no truncation
   marker. compare_bytecode capped at 200 silently.
4. match (gcc -O2): checksum x33 vs x31 variant = true pair; checksum vs
   sum-of-bytes loop = different algorithm but HIGH semantic match with
   higher histogram/mnemonic scores than the true pair. Sequence order
   (LCS Dice 0.774 true vs 0.690 false) is the discriminator.
5. deobfuscate crafted set: 11/22 known opaque predicates missed
   (cmp reg,reg source; jae/jb/jg/jle/js/jns/jo/jp outcomes after a
   self-zeroing instruction; flag-safe push before the jump).
6. triage summary: chrome-headless-shell entropy 4.91 was a 512 KiB
   sample presented as whole-file fact (whole file: 6.52), and one LOW
   unverified TFL3 candidate was reported as embedded neural logic
   present although is_hybrid_binary=False.
"""
import os
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

# gcc -O2 .text slices (see module docstring #4).
CHECKSUM_X33 = ("f30f1efa0fb617b80515000084d2741889c14883c701c1e105"
                "01c801d00fb61784d275ecc30f1f00c3")
CHECKSUM_X31 = ("f30f1efa0fb607b90515000084c0741589ca4883c701c1e205"
                "29ca8d0c100fb60784c075eb89c8c3")
SUM_BYTES = "f30f1efa0fb60731d284c074100f1f004883c70101c20fb60784c075f389d0c3"


class TestScriptAndPythonInspect(unittest.TestCase):
    def _write(self, td, name, text):
        path = os.path.join(td, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def test_shebang_script_is_script_not_raw_binary(self):
        from binary_neural_engine import BinaryFormatInspector
        with tempfile.TemporaryDirectory() as td:
            path = self._write(td, "git", "#!/bin/bash -p\necho hi\n")
            res = BinaryFormatInspector.inspect(path)
        self.assertEqual(res["format"], "SCRIPT")
        self.assertEqual(res["interpreter"], "/bin/bash -p")
        self.assertEqual(res["lines_of_code"], 2)

    def test_relative_import_not_empty_string(self):
        from binary_neural_engine import BinaryFormatInspector
        with tempfile.TemporaryDirectory() as td:
            path = self._write(
                td, "sampler.py",
                "import os\nfrom . import wavio\nfrom .render import srt\n")
            res = BinaryFormatInspector.inspect(path)
        self.assertNotIn("", res["imports"])
        self.assertIn(".", res["imports"])
        self.assertIn(".render", res["imports"])
        self.assertFalse(res["imports_truncated"])

    def test_deobfuscate_file_skips_source_and_script(self):
        from binary_neural_engine import ContinuousDeobfuscator
        with tempfile.TemporaryDirectory() as td:
            py = self._write(td, "a.py", "x = 1\n")
            sh = self._write(td, "git", "#!/bin/bash -p\necho hi\n")
            for path, fmt in ((py, "PYTHON_SOURCE"), (sh, "SCRIPT")):
                res = ContinuousDeobfuscator.analyze_file(path)
                self.assertEqual(res["status"], "skipped", path)
                self.assertEqual(res["reason"], f"not_machine_code:{fmt}")
                self.assertEqual(res["total_bytes_analyzed"], 0)


class TestPyBytecodeTruncation(unittest.TestCase):
    SRC = "\n".join(f"def f{i}(x):\n    return x + {i}\n" for i in range(12))

    def test_limit_declares_truncation(self):
        from python_intelligence import PythonBytecodeAnalyzer
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "many.py")
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.SRC)
            res = PythonBytecodeAnalyzer.analyze_file(path, limit=3)
            full = PythonBytecodeAnalyzer.analyze_file(path, limit=100)
        self.assertEqual(res["code_objects_analyzed"], 3)
        self.assertEqual(res["code_objects_total"], 13)  # module + 12 defs
        self.assertTrue(res["code_objects_truncated"])
        self.assertEqual(res["status"], "partial")
        self.assertEqual(res["totals_scope"], "analyzed_only")
        self.assertEqual(full["status"], "ok")
        self.assertFalse(full["code_objects_truncated"])
        self.assertEqual(full["code_objects_total"], 13)


class TestMatchSequenceGate(unittest.TestCase):
    def test_true_variant_matches_false_skeleton_rejected(self):
        from binary_neural_engine import SemanticFunctionMatcher
        true_pair = SemanticFunctionMatcher.match_functions(CHECKSUM_X33, CHECKSUM_X31)
        false_pair = SemanticFunctionMatcher.match_functions(CHECKSUM_X33, SUM_BYTES)
        self.assertTrue(true_pair["is_semantic_match"], true_pair)
        self.assertGreaterEqual(true_pair["mnemonic_sequence_dice"], 0.72)
        # Order-blind scores really are higher for the false pair; the
        # verdict must follow sequence order instead.
        self.assertGreater(false_pair["cosine_similarity"],
                           true_pair["cosine_similarity"])
        self.assertLess(false_pair["mnemonic_sequence_dice"], 0.72)
        self.assertFalse(false_pair["is_semantic_match"])
        self.assertEqual(false_pair["confidence"], "LOW / DIVERGENT_SEQUENCE")


class TestDeobfuscateKnownPredicates(unittest.TestCase):
    CASES = [
        ("31c074029090c3", 1),    # xor eax,eax; je  always
        ("29c975029090c3", 1),    # sub ecx,ecx; jne never
        ("39c075029090c3", 1),    # cmp eax,eax; jne never
        ("3bc074029090c3", 1),    # cmp eax,eax; je  always
        ("31c0507402909058c3", 1),  # xor; push rax; je always (flag-safe)
        ("31c073029090c3", 1),    # xor; jae always (CF=0)
        ("31c072029090c3", 1),    # xor; jb  never  (CF=0)
        ("31c07f029090c3", 1),    # xor; jg  never  (ZF=1)
        ("31c07e029090c3", 1),    # xor; jle always
        ("31c078029090c3", 1),    # xor; js  never  (SF=0)
        ("31c079029090c3", 1),    # xor; jns always
        ("31c070029090c3", 1),    # xor; jo  never  (OF=0)
        ("31c07a029090c3", 1),    # xor; jp  always (PF=1)
        ("31c083f80174029090c3", 0),  # xor; cmp eax,1; je unknown
        ("31c0ffc374029090c3", 0),    # xor; inc ebx; je unknown
        ("85c074029090c3", 0),    # test eax,eax; je unknown
        ("21c074029090c3", 0),    # and eax,eax; je unknown
        ("4931c074029090c3", 0),  # xor r8,rax; je unknown (REX)
    ]

    def test_crafted_cases_capstone_and_fallback(self):
        import binary_neural_engine as engine
        for hx, expected in self.CASES:
            res = engine.ContinuousDeobfuscator.deobfuscate_cfg(bytes.fromhex(hx))
            self.assertEqual(res["opaque_predicates_detected"], expected, hx)
        original = engine.HAS_CAPSTONE
        engine.HAS_CAPSTONE = False
        try:
            for hx, expected in self.CASES:
                res = engine.ContinuousDeobfuscator.deobfuscate_cfg(bytes.fromhex(hx))
                self.assertEqual(res["opaque_predicates_detected"], expected,
                                 f"fallback {hx}")
        finally:
            engine.HAS_CAPSTONE = original


class TestTriageSummaryHonesty(unittest.TestCase):
    def _summary(self, **kw):
        from analysis_orchestrator import BinaryTriageOrchestrator
        base = dict(can_path="/x", pe_inspect={"format": "ELF"},
                    pe_forensics=None, sig_intel=None, deobf=None,
                    crash_rca=None, ghidra_cg=None)
        base.update(kw)
        return BinaryTriageOrchestrator._synthesize_triage_summary(**base)

    def test_sampled_entropy_and_low_candidate_declared(self):
        summary = self._summary(hybrid_res={
            "overall_shannon_entropy": 4.9111,
            "entropy_sample_bytes": 524288,
            "entropy_sample_truncated": True,
            "is_hybrid_binary": False,
            "embedded_logic_assets_count": 1,
            "findings": [{"type": "TensorFlow Lite FlatBuffer Candidate (Unverified)",
                          "confidence": "LOW"}],
        })
        facts = " | ".join(summary["observed_facts"])
        self.assertIn("sample, not whole file", facts)
        self.assertIn("Unverified embedded-asset candidates", facts)
        self.assertNotIn("assets detected", facts)
        self.assertNotIn("EMBEDDED_NEURAL_INFERENCE_LOGIC_PRESENT",
                         summary["heuristic_indicators"])

    def test_python_fallback_no_fabricated_pdata(self):
        summary = self._summary(
            pe_inspect={"format": "PYTHON_SOURCE"},
            pe_forensics={"status": "ok",
                          "pdata_functions": {"count": 0, "functions": []},
                          "msvc_rtti": {"count": 0, "classes": []}},
        )
        self.assertNotIn(".pdata", " | ".join(summary["observed_facts"]))


if __name__ == "__main__":
    unittest.main()
