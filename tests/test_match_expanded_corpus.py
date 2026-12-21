# -*- coding: utf-8 -*-
"""Expanded match-corpus guards (2026-12-19, roadmap item 4).

Corpus: bench/match-corpus/build_expanded.py -- 47 functions (crafted.c
+ bench target/normal/cff sources) x gcc -O0/-O1/-O2/-Os/-O2+stripped
= 235 slices, 27,495 labeled pairs. Measured: -O0<->-O2 true Dice
median 0.393, whole-matcher 0/47; false Dice up to 1.0, whole-matcher
239/27,025 false matched; no threshold/feature separates cross-opt
true from false, so SEQUENCE_DICE_THRESHOLD stays 0.72. These fixtures
pin the measured behavior, including the declared limitations.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from binary_neural_engine import SemanticFunctionMatcher as M  # noqa: E402

# gcc 13.3 slices from scores_expanded.json
BUBBLE_O0 = ("f30f1efa554889e548897de88975e4c745f400000000e9c3000000c745f800000000e99f0000"
    "008b45f84898488d148500000000488b45e84801d08b108b45f848984883c001488d0c850000"
    "0000488b45e84801c88b0039c27e678b45f84898488d148500000000488b45e84801d08b0089"
    "45fc8b45f848984883c001488d148500000000488b45e84801d08b55f84863d2488d0c950000"
    "0000488b55e84801ca8b0089028b45f848984883c001488d148500000000488b45e84801c28b"
    "45fc89028345f8018b45f88d50018b45e42b45f439c20f8c4dffffff8345f4018b45f43b45e4"
    "0f8c31ffffff90905dc3")
BUBBLE_O2 = ("f30f1efa85f67e544c8d4f0483fe017e460f1f80000000008d56fe4889f84d8d0491660f1f44"
    "0000f30f7e00660f70c8e5660f7ec2660f7ec939d17d09660f70c0e1660fd6004883c0044c39"
    "c075d983ee0183fe017fc183ee0175b0c3")
HASH31_O0 = ("f30f1efa554889e548897de8c745fc05150000eb238b55fc89d0c1e00529d089c1488b45e848"
    "8d5001488955e80fb6000fb6c001c88945fc488b45e80fb60084c075d28b45fc5dc3")
HASH33_O0 = ("f30f1efa554889e548897de8c745fc00000000eb228b55fc89d0c1e0058d0c10488b45e8488d"
    "5001488955e80fb6000fb6c001c88945fc488b45e80fb60084c075d38b45fc5dc3")
MAX_O0 = ("f30f1efa554889e548897de88975e4488b45e88b008945f8c745fc01000000eb388b45fc4898"
    "488d148500000000488b45e84801d08b003945f87d198b45fc4898488d148500000000488b45"
    "e84801d08b008945f88345fc018b45fc3b45e47cc08b45f85dc3")
MIN_O0 = ("f30f1efa554889e548897de88975e4488b45e88b008945f8c745fc01000000eb388b45fc4898"
    "488d148500000000488b45e84801d08b003945f87e198b45fc4898488d148500000000488b45"
    "e84801d08b008945f88345fc018b45fc3b45e47cc08b45f85dc3")


class TestMatchExpandedCorpus(unittest.TestCase):
    def test_threshold_kept_on_expanded_evidence(self):
        self.assertEqual(M.SEQUENCE_DICE_THRESHOLD, 0.72)

    def test_cross_opt_true_pair_not_matched_declared_limit(self):
        # bubble_sort -O0 vs -O2: same function, Dice 0.2316 measured.
        dice = M._mnemonic_sequence_dice(bytes.fromhex(BUBBLE_O0),
                                         bytes.fromhex(BUBBLE_O2))
        self.assertAlmostEqual(dice, 0.2316, places=3)
        self.assertFalse(M.match_functions(BUBBLE_O0, BUBBLE_O2)
                         ["is_semantic_match"])

    def test_identical_pair_matched(self):
        self.assertTrue(M.match_functions(BUBBLE_O2, BUBBLE_O2)
                        ["is_semantic_match"])

    def test_same_skeleton_false_pairs_still_match_declared_limit(self):
        # Distinct functions, near-identical skeletons: measured Dice
        # hash31/hash33 0.9388, max/min_array 0.9688. Pinning the known
        # false-match limitation so any future gate change must move
        # these numbers deliberately, not silently.
        for a, b, expected in ((HASH31_O0, HASH33_O0, 0.9388),
                               (MAX_O0, MIN_O0, 0.9688)):
            dice = M._mnemonic_sequence_dice(bytes.fromhex(a),
                                             bytes.fromhex(b))
            self.assertAlmostEqual(dice, expected, places=3)
            self.assertTrue(M.match_functions(a, b)["is_semantic_match"])


if __name__ == "__main__":
    unittest.main()
