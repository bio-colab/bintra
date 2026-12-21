"""Small regression cases independent of the SciPy benchmark and .NET compiler."""
import json
import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from bintra_engine import SubspaceAnalyzer, CrossLayerCircuitAnalyzer, SafetensorsHandler
from ghidra_pcode_vectorizer import (
    PcodeFunctionMatcher, PcodeSimilarityIndex, PcodeDeobfuscator, ControlFlowGraphAnalyzer
)
from windows_intelligence.managed_arithmetic import _predict, PARSE, WRITE


class Foundations(unittest.TestCase):
    def test_structural_collision(self):
        def ops(op, k):
            return [dict(opcode="COPY", inputs=["a"], output="x"),
                    dict(opcode=op, inputs=["x", "b"], output="y"),
                    dict(opcode="INT_ADD", inputs=["y", k], output="z"),
                    dict(opcode="INT_LEFT", inputs=["z", "1"], output="t"),
                    dict(opcode="RETURN", inputs=["addr", "t"])]
        a = ops("INT_AND", "1")
        index = PcodeSimilarityIndex()
        index.index_function(dict(pcode_ops=a))
        for b in [ops("INT_OR", "1"), ops("INT_AND", "2")]:
            for report in [PcodeFunctionMatcher.match(a, b), index.search(b)["matches"][0]]:
                self.assertFalse(report["is_semantic_match"])
                self.assertFalse(report["behavioral_equivalence_established"])
        self.assertTrue(PcodeFunctionMatcher.match(a, a)["is_semantic_match"])

    def test_branch_requires_exact_condition(self):
        xor = dict(opcode="INT_XOR", inputs=["a", "a"], output="t1")
        for args in (["t1", "t10"], ["t1"], ["dest", "t10"]):
            report = PcodeDeobfuscator.detect_opaque_predicates(
                [xor, dict(opcode="CBRANCH", inputs=args)])
            self.assertEqual(report["prunable_operations"], [])

    def test_graph_depth_and_components(self):
        graph = [dict(id=i, successors=[i+1] if i<3000 else []) for i in range(3001)]
        graph.append(dict(id=4000, successors=[4000]))
        report = ControlFlowGraphAnalyzer.analyze_cfg(graph)
        self.assertEqual(report["weak_components"], 2)
        self.assertEqual(report["back_edges_count"], 1)
        self.assertEqual(report["cyclomatic_complexity"], 3)

    def test_numeric_invariants(self):
        for scale in [1e-25, 1e-8, 1e25]:
            a = np.eye(3) * scale
            s = SubspaceAnalyzer.analyze_svd(a)
            rank = CrossLayerCircuitAnalyzer.compute_effective_rank(a)
            self.assertAlmostEqual(s["energy_retained_ratio"], 1)
            self.assertEqual(rank["participation_ratio"], 3)
            self.assertEqual(rank["effective_rank"], 3)
            json.dumps((s, rank), allow_nan=False)
        for mode in ("svd_modes", "coordinate_slice", "sparse_extremes"):
            for a in [np.array(0), np.empty((0, 2)), np.array([np.inf])]:
                self.assertEqual(SubspaceAnalyzer.inspect_subspace(a, mode)["status"], "error")

    def test_bfloat_nan_payload(self):
        a = np.array([0x7f800001, 0xffffffff], dtype=np.uint32).view(np.float32)
        result = np.frombuffer(SafetensorsHandler._float32_to_bf16_bytes(a), dtype=np.uint16)
        self.assertTrue(np.all((result & 0x7f80) == 0x7f80))
        self.assertTrue(np.all((result & 127) != 0))

    def test_batch_cosine(self):
        values = PcodeFunctionMatcher.match_batch([[1,0],[0,0]], [[1,1]])
        np.testing.assert_allclose(values, [[2**-0.5],[0]])
        self.assertEqual(PcodeFunctionMatcher.match_vectors([1,0],[1,1])["similarity"], 0.7071)

    @staticmethod
    def predict(body, inputs):
        code = bytes.fromhex("02169a2801000000" + body + "28020000002a")
        return _predict(code, {1: PARSE, 2: WRITE, 0x01000001: "i4"}.get, inputs)

    def test_signed_math(self):
        self.assertEqual(self.predict("195b", [-7, 7]), [-2, 2])
        self.assertEqual(self.predict("195d", [-7, 7]), [-1, 1])
        self.assertEqual(self.predict("1f2062", [-7, 7]), [-7, 7])
        self.assertEqual(self.predict("1764", [-1]), [2147483647])
        self.assertEqual(self.predict("66", [-1, 0]), [0, -1])

    def test_traps_never_produce_partial_predictions(self):
        for body in ["165b", "155b", "155d", "2bfe", "2bff", "2b01ff", "1101",
                     "268d01000001", "26158d01000001", "26178d010000011794",
                     "2620011000008d01000001", "17d8"]:
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.predict(body, [1, -2147483648])
