"""CFF dispatcher calibration guards (cycle 8).

Labeled corpus: bench/cff-corpus (202 functions: 9 crafted flattened,
193 known-unobfuscated mingw/ELF/normal). Before the return-fraction
gate: TP=4 FN=2 FP=8 precision=0.333. The 5 cycle-7 false positives
(mingw printf runtime) all had return_fraction <= 0.045; detected
true CFF >= 0.097. Gate at 0.07: FP=1 (a hand-written parser state
machine, a genuine dispatcher topology), precision=0.857.
These synthetic CFGs encode the measured feature shapes.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ghidra_pcode_vectorizer import ControlFlowGraphAnalyzer


def blocks(spec):
    out = []
    for bid, succ in spec.items():
        out.append({"id": bid, "start": hex(0x1000 + bid * 0x10),
                    "successors": list(succ)})
    for b in out:
        b["predecessors"] = [x["id"] for x in out if b["id"] in x["successors"]]
        b["in_degree"] = len(b["predecessors"])
        b["out_degree"] = len(b["successors"])
    return out


class TestCffReturnFractionGate(unittest.TestCase):
    def test_normal_loop_header_not_flagged(self):
        # Loop header (1) with two back-edges (continue + latch) and
        # out-degree 2, but body blocks flow forward: return_fraction
        # 0/7, the mingw printf FP shape (measured <= 0.045).
        spec = {0: [1, 27], 1: [2, 27], 2: [3, 25]}
        for i in range(3, 24):
            spec[i] = [i + 1]
        spec[24] = [26]
        spec[25] = [1]        # continue: sole return, 1 of 27 blocks
        spec[26] = [1, 27]    # latch with exit branch
        spec[27] = []
        cfg = ControlFlowGraphAnalyzer.analyze_cfg(blocks(spec))
        self.assertFalse(cfg["has_cff_backbone"])
        self.assertEqual(cfg["dispatcher_blocks"], [])

    def test_flattened_dispatcher_flagged_with_evidence(self):
        # Case blocks return to dispatcher (1) as sole successor:
        # return_fraction 3/5 = 0.6, the true-CFF shape.
        cfg = ControlFlowGraphAnalyzer.analyze_cfg(blocks({
            0: [1], 1: [2, 3], 2: [1], 3: [1], 4: [1], 5: [],
            # block 4 reached via dispatcher chain variant below
        }))
        # 4 is unreachable in this spec; use reachable variant instead
        cfg = ControlFlowGraphAnalyzer.analyze_cfg(blocks({
            0: [1], 1: [2, 3], 2: [1], 3: [4, 5], 4: [1], 5: [1],
        }))
        self.assertTrue(cfg["has_cff_backbone"])
        d = cfg["dispatcher_blocks"][0]
        self.assertEqual(d["block_id"], 1)
        self.assertGreaterEqual(d["return_fraction"], 0.07)
        self.assertGreaterEqual(d["incoming_back_edges"], 2)

    def test_large_function_low_return_fraction_not_flagged(self):
        # 40-block function, loop header with 2 back-edges but only
        # 1 sole-return block: return_fraction ~0.026 (gdtoa shape).
        spec = {0: [1], 1: [2, 39]}
        for i in range(2, 37):
            spec[i] = [i + 1]
        spec[37] = [1]
        spec[38] = [1, 39]
        spec[39] = []
        # make 38 reachable: 36 -> 38 instead of 37
        spec[36] = [37, 38]
        cfg = ControlFlowGraphAnalyzer.analyze_cfg(blocks(spec))
        self.assertFalse(cfg["has_cff_backbone"])


class TestCffSplitReturnHub(unittest.TestCase):
    """Cycle 10: -O0 splits the dispatcher into header + return hub.

    Corpus shapes: flattened_big@O0 hub 21 return blocks (rf 0.196),
    flattened_sum@O0 hub 5 (0.263); every negative hub candidate in
    the 193 unobfuscated functions had <=2 return blocks. Rule:
    hub sole-successor is a header with out>=2 via a back-edge,
    return_blocks>=3, return_fraction>=0.07. Corpus TP 6->8,
    precision/recall 0.857/0.667 -> 0.889/0.889, FP unchanged.
    """

    def _hub_spec(self, case_count, filler=0):
        # 0 entry, 1 header (out 2), 2.. case chain ends returning
        # to hub, hub -> header is the single back-edge, last = exit.
        hub = 2 + case_count + filler
        exit_id = hub + 1
        spec = {0: [1], 1: [2, exit_id], hub: [1], exit_id: []}
        for i in range(case_count):
            spec[2 + i] = [hub]
        # reach cases 3.. via header chain block 2 branching is not
        # needed for topology: DFS visits unvisited components too,
        # but keep them reachable through filler chain instead.
        for i in range(filler):
            spec[2 + case_count + i] = [2 + case_count + i + 1]
        return spec, hub

    def test_split_return_hub_flagged(self):
        spec, hub = self._hub_spec(5)
        cfg = ControlFlowGraphAnalyzer.analyze_cfg(blocks(spec))
        self.assertTrue(cfg["has_cff_backbone"])
        d = [x for x in cfg["dispatcher_blocks"]
             if x.get("pattern") == "split_return_hub"]
        self.assertEqual(len(d), 1)
        self.assertEqual(d[0]["block_id"], hub)
        self.assertEqual(d[0]["header_block_id"], 1)
        self.assertEqual(d[0]["return_blocks"], 5)

    def test_two_return_latch_not_flagged(self):
        # Nested-loop / mingw latch shape: 2 return blocks, the
        # measured negative maximum, must stay unflagged even at
        # high return_fraction.
        spec, hub = self._hub_spec(2)
        cfg = ControlFlowGraphAnalyzer.analyze_cfg(blocks(spec))
        self.assertFalse(cfg["has_cff_backbone"])

    def test_hub_low_return_fraction_not_flagged(self):
        # 3 return blocks diluted in a large function: rf < 0.07.
        spec = {0: [1], 1: [2, 60], 59: [1], 60: []}
        for i in range(2, 56):
            spec[i] = [i + 1]
        spec[55] = [59]
        spec[56] = [59]
        spec[57] = [59]
        spec[58] = [59]
        cfg = ControlFlowGraphAnalyzer.analyze_cfg(blocks(spec))
        self.assertFalse(cfg["has_cff_backbone"])


if __name__ == "__main__":
    unittest.main()
