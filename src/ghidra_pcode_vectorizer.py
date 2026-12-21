#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bintra Ghidra P-Code Continuous Semantic Vectorizer.
Bridges Ghidra's Symbolic Intermediate Representation (P-code & High P-code SSA)
with Bintra's Continuous Vector Space representations.

Capabilities:
1. P-Code Opcode Taxonomy & Normalization across 12 semantic operational classes.
2. Continuous Varnode Dataflow & Transition Tensor Embedding (64-D unit vector).
3. Roy-Vetterli Spectral Effective Rank computation on P-code transition matrices.
4. Compiler- and Architecture-Invariant Function Matching (x86, x64, ARM, ARM64).
5. Opaque Predicate & Dead P-Code Pruning for Clean Decompilation Feeding.
6. Ghidra Annotation Plan generator for bi-directional database mutation.
"""

import math
import hashlib
from collections import Counter
import os
import json
from typing import Dict, Any, List, Tuple, Optional, Set, Union
import numpy as np


# ============================================================================
# 1. GHIDRA P-CODE CANONICAL TAXONOMY (12 SEMANTIC BUCKETS)
# ============================================================================

PCODE_CATEGORIES = [
    "ALU_ARITH",             # 0: INT_ADD, INT_SUB, INT_MULT, INT_DIV, FLOAT_ADD...
    "ALU_LOGIC",             # 1: INT_AND, INT_OR, INT_XOR, BOOL_XOR, BOOL_AND...
    "BIT_SHIFT",             # 2: INT_LEFT, INT_RIGHT, INT_SRIGHT
    "COMPARE",               # 3: INT_EQUAL, INT_NOTEQUAL, INT_LESS, INT_SLESS...
    "CONTROL_BRANCH_COND",   # 4: CBRANCH
    "CONTROL_BRANCH_UNCOND", # 5: BRANCH, BRANCHIND
    "CONTROL_CALL",          # 6: CALL, CALLIND, CALLOTHER
    "CONTROL_RETURN",        # 7: RETURN
    "MEMORY_LOAD",           # 8: LOAD, PTRSUB, PTRADD, SEGMENTOP
    "MEMORY_STORE",          # 9: STORE
    "SUBPIECE_CAST",         # 10: INT_ZEXT, INT_SEXT, PIECE, SUBPIECE, CAST, TRUNC
    "SSA_PHI",               # 11: MULTIEQUAL, INDIRECT
]

CAT_TO_INDEX: Dict[str, int] = {cat: i for i, cat in enumerate(PCODE_CATEGORIES)}

OPCODE_MAP: Dict[str, str] = {
    # Integer Arithmetic
    "INT_ADD": "ALU_ARITH", "INT_SUB": "ALU_ARITH", "INT_CARRY": "ALU_ARITH",
    "INT_SCARRY": "ALU_ARITH", "INT_SBORROW": "ALU_ARITH", "INT_2COMP": "ALU_ARITH",
    "INT_NEGATE": "ALU_LOGIC", "INT_MULT": "ALU_ARITH", "INT_DIV": "ALU_ARITH",
    "INT_SDIV": "ALU_ARITH", "INT_REM": "ALU_ARITH", "INT_SREM": "ALU_ARITH",
    # Floating Point Arithmetic
    "FLOAT_ADD": "ALU_ARITH", "FLOAT_SUB": "ALU_ARITH", "FLOAT_MULT": "ALU_ARITH",
    "FLOAT_DIV": "ALU_ARITH", "FLOAT_NEG": "ALU_ARITH", "FLOAT_ABS": "ALU_ARITH",
    "FLOAT_SQRT": "ALU_ARITH",
    # Bitwise and Boolean Logic
    "INT_AND": "ALU_LOGIC", "INT_OR": "ALU_LOGIC", "INT_XOR": "ALU_LOGIC",
    "BOOL_XOR": "ALU_LOGIC", "BOOL_AND": "ALU_LOGIC", "BOOL_OR": "ALU_LOGIC",
    "BOOL_NEGATE": "ALU_LOGIC",
    # Bit shifts
    "INT_LEFT": "BIT_SHIFT", "INT_RIGHT": "BIT_SHIFT", "INT_SRIGHT": "BIT_SHIFT",
    # Comparisons
    "INT_EQUAL": "COMPARE", "INT_NOTEQUAL": "COMPARE", "INT_LESS": "COMPARE",
    "INT_SLESS": "COMPARE", "INT_LESSEQUAL": "COMPARE", "INT_SLESSEQUAL": "COMPARE",
    "FLOAT_EQUAL": "COMPARE", "FLOAT_NOTEQUAL": "COMPARE", "FLOAT_LESS": "COMPARE",
    "FLOAT_LESSEQUAL": "COMPARE", "FLOAT_NAN": "COMPARE",
    # Control flow
    "CBRANCH": "CONTROL_BRANCH_COND",
    "BRANCH": "CONTROL_BRANCH_UNCOND", "BRANCHIND": "CONTROL_BRANCH_UNCOND",
    "CALL": "CONTROL_CALL", "CALLIND": "CONTROL_CALL", "CALLOTHER": "CONTROL_CALL",
    "RETURN": "CONTROL_RETURN",
    # Memory and pointers
    "LOAD": "MEMORY_LOAD", "PTRSUB": "MEMORY_LOAD", "PTRADD": "MEMORY_LOAD",
    "SEGMENTOP": "MEMORY_LOAD",
    "STORE": "MEMORY_STORE",
    # Type casts and slicing
    "INT_ZEXT": "SUBPIECE_CAST", "INT_SEXT": "SUBPIECE_CAST", "PIECE": "SUBPIECE_CAST",
    "SUBPIECE": "SUBPIECE_CAST", "CAST": "SUBPIECE_CAST", "TRUNC": "SUBPIECE_CAST",
    "FLOAT2FLOAT": "SUBPIECE_CAST", "INT2FLOAT": "SUBPIECE_CAST", "FLOAT2INT": "SUBPIECE_CAST",
    # Data movement & bit-counting
    "COPY": "SUBPIECE_CAST", "POPCOUNT": "ALU_ARITH", "LZCOUNT": "ALU_ARITH",
    # High P-Code SSA Phis
    "MULTIEQUAL": "SSA_PHI", "INDIRECT": "SSA_PHI",
}


# ============================================================================
# 2. P-CODE VECTORIZER ENGINE
# ============================================================================

class PcodeVectorizer:
    """
    Transforms Ghidra P-code operations and High P-code SSA AST into
    continuous semantic vectors invariant across CPU architectures and compiler passes.
    """

    NUM_CATEGORIES = len(PCODE_CATEGORIES)  # 12
    VECTOR_DIM = 64

    @classmethod
    def classify_opcode(cls, opcode: str) -> str:
        if not isinstance(opcode, str):
            return "UNKNOWN"
        clean = opcode.strip().upper()
        return OPCODE_MAP.get(clean, "UNKNOWN")

    @classmethod
    def vectorize_pcode_ops(cls, pcode_ops: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Vectorizes a sequence of P-code operations.
        Each item in pcode_ops is expected to have:
            - 'opcode': str (e.g. 'INT_ADD', 'CBRANCH', 'LOAD')
            - 'inputs': optional list of dicts/strings representing Varnodes
            - 'output': optional varnode representation
        """
        if not pcode_ops:
            return {
                "vector": np.zeros(cls.VECTOR_DIM, dtype=np.float32).tolist(),
                "effective_rank": 0.0,
                "participation_ratio": 0.0,
                "op_count": 0,
                "category_histogram": {cat: 0 for cat in PCODE_CATEGORIES},
                "dominance_ratio": 0.0,
                "known_op_count": 0,
                "unknown_op_count": 0,
            }

        cat_counts = np.zeros(cls.NUM_CATEGORIES, dtype=np.float32)
        transitions = np.zeros((cls.NUM_CATEGORIES, cls.NUM_CATEGORIES), dtype=np.float32)

        prev_cat_idx: Optional[int] = None
        total_inputs = 0
        total_outputs = 0
        has_calls = 0
        has_returns = 0

        unknown_ops = 0
        for op in pcode_ops:
            if not isinstance(op, dict):
                unknown_ops += 1
                continue
            op_name = op.get("opcode", op.get("mnemonic", "UNKNOWN"))
            cat = cls.classify_opcode(op_name)
            if cat == "UNKNOWN":
                unknown_ops += 1
                continue
            cat_idx = CAT_TO_INDEX[cat]
            cat_counts[cat_idx] += 1.0

            if prev_cat_idx is not None:
                transitions[prev_cat_idx, cat_idx] += 1.0
            prev_cat_idx = cat_idx

            inputs = op.get("inputs", [])
            total_inputs += len(inputs) if isinstance(inputs, list) else 1
            if op.get("output") is not None:
                total_outputs += 1
            if cat == "CONTROL_CALL":
                has_calls += 1
            elif cat == "CONTROL_RETURN":
                has_returns += 1

        total_ops = float(len(pcode_ops))
        norm_hist = cat_counts / max(total_ops, 1.0)

        # Spectral Effective Rank of the P-Code Transition Matrix
        trans_sum = float(np.sum(transitions))
        if trans_sum > 0:
            p_mat = transitions / trans_sum
            s_vals = np.linalg.svd(p_mat, compute_uv=False)
            s_pos = s_vals[s_vals > 1e-12]
            p_s = s_pos / np.sum(s_pos)
            spectral_entropy = float(-np.sum(p_s * np.log(p_s + 1e-15)))
            eff_rank = float(np.exp(spectral_entropy))
            energy = s_pos ** 2
            part_ratio = float((np.sum(energy) ** 2) / max(float(np.sum(energy ** 2)), 1e-12))
            s0 = float(s_vals[0])
            s1 = float(s_vals[1]) if len(s_vals) > 1 else 1e-6
            dominance_ratio = float(s0 / max(s1, 1e-6))
        else:
            eff_rank = 1.0
            part_ratio = 1.0
            dominance_ratio = 1.0

        # Build 64-Dimensional Continuous Vector:
        # 0..11: Normalized Category Histogram (12)
        # 12..23: Category Marginal Transition Inflow (12)
        # 24..35: Category Marginal Transition Outflow (12)
        # 36..47: First 12 singular values of Transition Tensor (12)
        # 48..63: Structural Metrics (entropy, calls, returns, density, rank, etc.) (16)
        vec = np.zeros(cls.VECTOR_DIM, dtype=np.float32)
        vec[0:12] = norm_hist

        if trans_sum > 0:
            inflow = np.sum(transitions, axis=0) / trans_sum
            outflow = np.sum(transitions, axis=1) / trans_sum
            vec[12:24] = inflow
            vec[24:36] = outflow
            vec[36:48] = s_vals[:12] / max(float(s_vals[0]), 1e-6)

        # Structural telemetry slots
        vec[48] = math.log1p(total_ops) / 10.0
        vec[49] = eff_rank / float(cls.NUM_CATEGORIES)
        vec[50] = part_ratio / float(cls.NUM_CATEGORIES)
        vec[51] = min(dominance_ratio / 5.0, 1.0)
        vec[52] = (total_inputs / max(total_ops, 1.0)) / 4.0
        vec[53] = math.log1p(has_calls) / 5.0
        vec[54] = 1.0 if has_returns > 0 else 0.0
        vec[55] = norm_hist[CAT_TO_INDEX["ALU_LOGIC"]] + norm_hist[CAT_TO_INDEX["ALU_ARITH"]]
        vec[56] = norm_hist[CAT_TO_INDEX["MEMORY_LOAD"]] + norm_hist[CAT_TO_INDEX["MEMORY_STORE"]]
        vec[57] = norm_hist[CAT_TO_INDEX["CONTROL_BRANCH_COND"]]
        vec[58] = norm_hist[CAT_TO_INDEX["SSA_PHI"]]
        vec[59] = norm_hist[CAT_TO_INDEX["SUBPIECE_CAST"]]
        vec[60] = min((total_outputs / max(float(total_inputs), 1.0)), 1.0)
        vec[61] = min((norm_hist[CAT_TO_INDEX["CONTROL_BRANCH_COND"]] + norm_hist[CAT_TO_INDEX["CONTROL_BRANCH_UNCOND"]]) * 5.0, 1.0)
        vec[62] = min(norm_hist[CAT_TO_INDEX["ALU_ARITH"]] / max(norm_hist[CAT_TO_INDEX["ALU_LOGIC"]], 0.05) / 10.0, 1.0)
        vec[63] = min((norm_hist[CAT_TO_INDEX["MEMORY_LOAD"]] + norm_hist[CAT_TO_INDEX["MEMORY_STORE"]]) * 3.0, 1.0)

        # Normalize to unit sphere
        norm = float(np.linalg.norm(vec))
        if norm > 1e-12:
            vec /= norm

        hist_dict = {cat: int(cat_counts[i]) for i, cat in enumerate(PCODE_CATEGORIES)}
        return {
            "vector": vec.tolist(),
            "effective_rank": round(eff_rank, 4),
            "participation_ratio": round(part_ratio, 4),
            "dominance_ratio": round(dominance_ratio, 4),
            "op_count": int(total_ops),
            "known_op_count": int(total_ops) - unknown_ops,
            "unknown_op_count": unknown_ops,
            "category_histogram": hist_dict,
        }

    @classmethod
    def vectorize_high_function(
        cls,
        pcode_ops: List[Dict[str, Any]],
        basic_blocks: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """Vectorizes P-code operations and folds optional CFG basic_blocks topology."""
        res = cls.vectorize_pcode_ops(pcode_ops)
        if basic_blocks:
            cfg = ControlFlowGraphAnalyzer.analyze_cfg(basic_blocks)
            vec = np.array(res["vector"], dtype=np.float32)
            # Blend CFG cyclomatic complexity and back-edge density into high-level telemetry
            num_blocks = max(float(cfg.get("block_count", 0)), 1.0)
            cyc = float(cfg.get("cyclomatic_complexity", 1))
            back_edges = float(cfg.get("back_edge_count", 0))
            vec[61] = min(vec[61] * 0.7 + min(cyc / 20.0, 1.0) * 0.3, 1.0)
            vec[62] = min(vec[62] * 0.7 + min(back_edges / num_blocks, 1.0) * 0.3, 1.0)
            norm = float(np.linalg.norm(vec))
            if norm > 1e-12:
                vec /= norm
            res["vector"] = vec.tolist()
            res["cfg_topology"] = cfg
        return res


# ============================================================================
# 3. P-CODE SEMANTIC MATCHER (CROSS-ARCHITECTURE EQUIVALENCE)
# ============================================================================

class PcodeFunctionMatcher:
    """
    Scores P-code distributions and identifies structural match candidates.
    Achieves architecture-invariant matching across x86, x64, ARM, and ARM64.
    """

    MATCH_THRESHOLD = 0.90
    HIGH_CONFIDENCE_THRESHOLD = 0.95

    @classmethod
    def match_vectors(
        cls,
        v1: Any,
        v2: Any
    ) -> Dict[str, Any]:
        """Matches either vector dictionaries, numeric arrays, or pcode op sequences."""
        if isinstance(v1, list) and v1 and isinstance(v1[0], dict):
            return cls.match(v1, v2)
        a, b = (np.asarray(v["vector"] if isinstance(v, dict) else v).reshape(1, -1)
                for v in (v1, v2))
        cos = float(cls.match_batch(a, b)[0, 0])
        return {"similarity": round(cos, 4), "is_match": cos >= cls.MATCH_THRESHOLD,
                "confidence": "HIGH" if cos >= cls.HIGH_CONFIDENCE_THRESHOLD else
                              ("MEDIUM" if cos >= cls.MATCH_THRESHOLD else "NO_MATCH")}

    @staticmethod
    def _signature(ops):
        # Preserve exact opcodes, operand order, constants and local def-use links.
        # External register names may differ across architectures.
        names = {}

        def operand(x):
            if isinstance(x, dict):
                try:
                    return json.dumps(x, sort_keys=True, default=repr)
                except (TypeError, ValueError):
                    return repr(x)
            if isinstance(x, str) and x.isidentifier():
                return names.setdefault(x, len(names))
            return (type(x).__name__, str(x))

        signature = []
        for op in ops or []:
            if not isinstance(op, dict):
                # VM malformed-stream tolerance: vectorize counts these as
                # unknown ops instead of crashing; signature must not either.
                signature.append(("<malformed>", (type(op).__name__, str(op)), operand(None)))
                continue
            raw_code = op.get("opcode", "")
            code = raw_code.upper() if isinstance(raw_code, str) else ""
            inputs = op.get("inputs", [])
            if not isinstance(inputs, (list, tuple)):
                inputs = [inputs]
            args = tuple("relocated" if code == "CBRANCH" and i == 0 and
                         isinstance(x, str) and x.startswith("0x") else operand(x)
                         for i, x in enumerate(inputs))
            signature.append((code, args, operand(op.get("output"))))
        # Keep the search index bounded per function, including long streams.
        return hashlib.sha256(json.dumps(signature, separators=(",", ":")).encode()).digest()

    @classmethod
    def match(
        cls,
        pcode_a: List[Dict[str, Any]],
        pcode_b: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        res_a = PcodeVectorizer.vectorize_pcode_ops(pcode_a)
        res_b = PcodeVectorizer.vectorize_pcode_ops(pcode_b)

        v_a = np.array(res_a["vector"], dtype=np.float32)
        v_b = np.array(res_b["vector"], dtype=np.float32)

        cosine = float(cls.match_batch(v_a[None, :], v_b[None, :])[0, 0])
        same_structure = cls._signature(pcode_a) == cls._signature(pcode_b)

        ops_a = res_a["op_count"]
        ops_b = res_b["op_count"]
        ops_ratio = (min(ops_a, ops_b) / max(ops_a, ops_b)) if max(ops_a, ops_b) > 0 else 0.0

        if res_a.get("known_op_count", ops_a) == 0 or res_b.get("known_op_count", ops_b) == 0:
            is_match = False
            confidence = "INSUFFICIENT_EVIDENCE"
            interpretation = (
                "No recognized P-code opcodes on at least one side "
                f"(known_a={res_a.get('known_op_count', 0)}, known_b={res_b.get('known_op_count', 0)}); "
                "structural-slot similarity alone is not semantic evidence."
            )
        elif ops_a < 5 or ops_b < 5:
            is_match = False
            confidence = "INSUFFICIENT_EVIDENCE"
            interpretation = (
                f"Insufficient P-code operations (func_a={ops_a}, func_b={ops_b}, minimum required: 5) "
                "to evaluate semantic equivalence reliably without high false-positive risk."
            )
        elif ops_ratio < 0.50 and max(ops_a, ops_b) >= 10:
            is_match = False
            confidence = "LOW_DIVERGENT_SCALE"
            interpretation = (
                f"P-code operation scale diverges significantly (ratio {round(ops_ratio, 2)} < 0.50); "
                "functions represent different structural scales and cannot be considered equivalent."
            )
        else:
            is_match = cosine >= cls.MATCH_THRESHOLD and same_structure
            if cosine >= cls.MATCH_THRESHOLD and not same_structure:
                confidence = "STRUCTURAL_MISMATCH"
                interpretation = "Similar feature distributions with different instructions or operands."
            elif is_match:
                confidence = "HIGH" if cosine >= cls.HIGH_CONFIDENCE_THRESHOLD else "MODERATE"
                interpretation = "High statistical correlation in P-code operation distribution and transition topology."
            elif cosine >= 0.80:
                confidence = "LOW"
                interpretation = "P-code routines share opcode category proportions but diverge in graph structure or instruction scale."
            else:
                confidence = "LOW"
                interpretation = "Substantial divergence in intermediate P-code operations or control flow."

        return {
            "pcode_cosine_similarity": round(cosine, 5),
            "is_semantic_match": is_match,
            "match_basis": "pcode_structural_candidate",
            "behavioral_equivalence_established": False,
            "confidence": confidence,
            "function_a_telemetry": {
                "ops": res_a["op_count"],
                "effective_rank": res_a["effective_rank"],
                "dominance_ratio": res_a["dominance_ratio"]
            },
            "function_b_telemetry": {
                "ops": res_b["op_count"],
                "effective_rank": res_b["effective_rank"],
                "dominance_ratio": res_b["dominance_ratio"]
            },
            "interpretation": interpretation
        }


# ============================================================================
# 4. CONTROL FLOW GRAPH (CFG) ANALYZER
# ============================================================================

    @classmethod
    def match_batch(cls, vecs_a: np.ndarray, vecs_b: np.ndarray) -> np.ndarray:
        """Vectorized N x M cosine similarity matrix for P-code embeddings."""
        def unit(rows):
            rows = np.asarray(rows, dtype=np.float64)
            if rows.ndim != 2 or not np.isfinite(rows).all():
                raise ValueError("Expected finite matrix")
            scale = np.abs(rows).max(axis=1, keepdims=True, initial=0)
            scaled = rows / np.where(scale == 0, 1, scale)
            norm = np.linalg.norm(scaled, axis=1, keepdims=True)
            return scaled / np.where(norm == 0, 1, norm)

        return np.clip(unit(vecs_a) @ unit(vecs_b).T, -1.0, 1.0)


class PcodeSimilarityIndex:
    """
    Scalable nearest-routine search over a corpus of Ghidra functions.

    Bridges the existing 64-D High P-Code behavioral vectorizer
    (PcodeVectorizer.vectorize_high_function) with the vectorized batch
    cosine engine (PcodeFunctionMatcher.match_batch) to answer the classic
    reverse-engineering question: "which routines in this program behave
    like this reference routine?" without pairwise O(N^2) Python loops.

    Streams functions one-by-one (compatible with GhidraExportStore.iter_functions)
    so multi-hundred-MB exports stay memory-bounded, and skips functions with
    too few P-code operations (import thunks, stubs) that would produce
    degenerate near-zero vectors.
    """

    DEFAULT_THRESHOLD = 0.75
    DEFAULT_LIMIT = 20
    MIN_PCODE_OPS = 1

    def __init__(self, min_pcode_ops: int = MIN_PCODE_OPS):
        self.min_pcode_ops = max(1, int(min_pcode_ops))
        self._names: List[str] = []
        self._entry_points: List[str] = []
        self._op_counts: List[int] = []
        self._known_op_counts: List[int] = []
        self._vectors: List[np.ndarray] = []
        self._signatures = []
        self.skipped_functions = 0

    @staticmethod
    def _function_pcode_ops(fn: Dict[str, Any]) -> List[Dict[str, Any]]:
        ops = fn.get("pcode_ops") or fn.get("pcode") or []
        return ops if isinstance(ops, list) else []

    def index_function(self, fn: Dict[str, Any]) -> bool:
        """Vectorizes one function record and adds it to the index.

        Returns True when the function was indexed, False when skipped
        (missing/too-small P-code stream).
        """
        ops = self._function_pcode_ops(fn)
        if len(ops) < self.min_pcode_ops:
            self.skipped_functions += 1
            return False
        vec_res = PcodeVectorizer.vectorize_high_function(
            ops, basic_blocks=fn.get("basic_blocks")
        )
        vec = np.array(vec_res.get("vector", []), dtype=np.float32)
        if vec_res.get("known_op_count", len(ops)) == 0:
            # Unknown-opcode-only stream: vector is structural slots only.
            self.skipped_functions += 1
            return False
        if vec.size != PcodeVectorizer.VECTOR_DIM or float(np.linalg.norm(vec)) <= 1e-12:
            self.skipped_functions += 1
            return False
        self._names.append(str(fn.get("name") or f"sub_{fn.get('entry_point', len(self._names))}"))
        self._entry_points.append(str(fn.get("entry_point") or ""))
        self._op_counts.append(int(vec_res.get("op_count", len(ops))))
        self._known_op_counts.append(int(vec_res.get("known_op_count", len(ops))))
        self._signatures.append(PcodeFunctionMatcher._signature(ops))
        self._vectors.append(vec)
        return True

    def build(self, functions_iter) -> int:
        """Indexes an iterable/stream of function records; returns indexed count."""
        for fn in functions_iter:
            if not isinstance(fn, dict):
                self.skipped_functions += 1
                continue
            self.index_function(fn)
        return len(self._vectors)

    @property
    def matrix(self) -> np.ndarray:
        if not self._vectors:
            return np.zeros((0, PcodeVectorizer.VECTOR_DIM), dtype=np.float32)
        return np.stack(self._vectors).astype(np.float32)

    def search(
        self,
        reference_ops: List[Dict[str, Any]],
        basic_blocks: Optional[List[Dict[str, Any]]] = None,
        threshold: float = DEFAULT_THRESHOLD,
        limit: int = DEFAULT_LIMIT,
    ) -> Dict[str, Any]:
        """Ranks indexed routines against a reference P-code operation stream."""
        if not isinstance(reference_ops, list) or not reference_ops:
            raise ValueError("reference_ops must be a non-empty list of P-code operations.")
        if threshold != threshold or threshold in (float("inf"), float("-inf")):
            raise ValueError("threshold must be a finite number.")
        if int(limit) < 0:
            raise ValueError("limit must be >= 0.")
        if len(self._vectors) == 0:
            return {
                "status": "empty_index",
                "indexed_functions": 0,
                "skipped_functions": self.skipped_functions,
                "matches": [],
                "matches_count": 0,
                "total_matches_above_threshold": 0,
                "truncated_by_limit": False,
            }

        ref_res = PcodeVectorizer.vectorize_high_function(reference_ops, basic_blocks=basic_blocks)
        if ref_res.get("known_op_count", len(reference_ops)) == 0:
            return {
                "status": "reference_without_known_pcode",
                "indexed_functions": len(self._vectors),
                "skipped_functions": self.skipped_functions,
                "reference_op_count": int(ref_res.get("op_count", len(reference_ops))),
                "reference_unknown_op_count": int(ref_res.get("unknown_op_count", 0)),
                "matches": [],
                "matches_count": 0,
                "total_matches_above_threshold": 0,
                "truncated_by_limit": False,
                "notice": "Reference stream contains no recognized P-code opcodes; similarity would be structural-slot noise.",
            }
        ref_vec = np.array(ref_res.get("vector", []), dtype=np.float32)
        if ref_vec.size != PcodeVectorizer.VECTOR_DIM:
            raise ValueError("Reference P-code stream produced an invalid vector.")

        sims = PcodeFunctionMatcher.match_batch(self.matrix, ref_vec.reshape(1, -1)).reshape(-1)
        order = np.argsort(-sims)

        threshold = float(max(-1.0, min(1.0, threshold)))
        ref_ops_n = int(ref_res.get("op_count", len(reference_ops)))
        total_above = int(sum(1 for v in sims if float(v) >= threshold))
        matches: List[Dict[str, Any]] = []
        signature = PcodeFunctionMatcher._signature(reference_ops)
        for idx in order[: max(0, int(limit))]:
            sim = float(sims[int(idx)])
            if sim < threshold:
                break
            compatible = signature == self._signatures[int(idx)]
            cand_ops = self._op_counts[int(idx)]
            # Same evidence limits match() enforces, declared per match:
            # cosine alone over <5 ops or at divergent scale is weak evidence.
            insufficient = ref_ops_n < 5 or cand_ops < 5
            scale_divergent = (
                max(ref_ops_n, cand_ops) >= 10
                and (min(ref_ops_n, cand_ops) / max(ref_ops_n, cand_ops)) < 0.50
            )
            matches.append({
                "function_name": self._names[int(idx)],
                "entry_point": self._entry_points[int(idx)],
                "pcode_cosine_similarity": round(sim, 4),
                "is_semantic_match": compatible and sim >= PcodeFunctionMatcher.MATCH_THRESHOLD,
                "match_basis": "pcode_structural_candidate",
                "behavioral_equivalence_established": False,
                "confidence": "STRUCTURAL_MISMATCH" if not compatible else (
                    "HIGH" if sim >= PcodeFunctionMatcher.HIGH_CONFIDENCE_THRESHOLD
                    else ("MEDIUM" if sim >= PcodeFunctionMatcher.MATCH_THRESHOLD else "LOW")
                ),
                "pcode_op_count": cand_ops,
                "known_pcode_op_count": self._known_op_counts[int(idx)],
                "insufficient_evidence": insufficient,
                "scale_divergent": scale_divergent,
            })

        return {
            "status": "ok",
            "indexed_functions": len(self._vectors),
            "skipped_functions": self.skipped_functions,
            "reference_op_count": int(ref_res.get("op_count", len(reference_ops))),
            "reference_effective_rank": ref_res.get("effective_rank"),
            "threshold": threshold,
            "matches_count": len(matches),
            "total_matches_above_threshold": total_above,
            "truncated_by_limit": total_above > len(matches),
            "reference_unknown_op_count": int(ref_res.get("unknown_op_count", 0)),
            "matches": matches,
        }


class ControlFlowGraphAnalyzer:
    """
    Analyzes Ghidra decompiled Basic Block Control Flow Graphs (CFG).
    Computes Cyclomatic Complexity, detects Control Flow Flattening (CFF)
    dispatcher backbones using rigorous DFS cycle/back-edge classification,
    and computes basic block topological metrics.
    """

    @classmethod
    def analyze_cfg(cls, basic_blocks: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not basic_blocks:
            return {
                "block_count": 0,
                "edge_count": 0,
                "cyclomatic_complexity": 1,
                "weak_components": 0,
                "has_cff_backbone": False,
                "dispatcher_blocks": [],
                "back_edges_count": 0,
                "back_edges": [],
                "topology": "EMPTY"
            }

        n = len(basic_blocks)
        edges = 0
        all_block_ids = []
        adj: Dict[int, List[int]] = {}

        for b in basic_blocks:
            b_id = b.get("id", 0)
            all_block_ids.append(b_id)
            succs = b.get("successors", [])
            edges += len(succs)
            adj[b_id] = list(succs)

        # -------------------------------------------------------------
        # Rigorous Graph-Theoretic DFS Cycle & Back-Edge Detection
        # Color codes: 0 = WHITE (unvisited), 1 = GRAY (active recursion), 2 = BLACK (done)
        # An edge u -> v is a back-edge iff v is GRAY (ancestor in active path).
        # This is independent of block ID ordering and works on arbitrary graphs.
        # -------------------------------------------------------------
        entry_id = None
        for b in basic_blocks:
            in_deg = b.get("in_degree", len(b.get("predecessors", [])))
            if in_deg == 0:
                entry_id = b.get("id", 0)
                break
        if entry_id is None and basic_blocks:
            entry_id = basic_blocks[0].get("id", 0)

        color: Dict[int, int] = {b_id: 0 for b_id in all_block_ids}
        back_edges: List[Tuple[int, int]] = []

        for root in [entry_id] + all_block_ids:
            if root not in color or color[root]:
                continue
            color[root] = 1
            stack = [(root, iter(adj[root]))]
            while stack:
                u, children = stack[-1]
                v = next(children, None)
                if v is None:
                    color[u] = 2
                    stack.pop()
                elif color.get(v) == 1:
                    back_edges.append((u, v))
                elif color.get(v) == 0:
                    color[v] = 1
                    stack.append((v, iter(adj[v])))

        # Weak components must ignore direction, unlike DFS back edges.
        neighbors = {u: set() for u in adj}
        indegree = Counter()
        for u, children in adj.items():
            for v in children:
                if v in adj:
                    neighbors[u].add(v)
                    neighbors[v].add(u)
                    indegree[v] += 1
        remaining = set(adj)
        components = 0
        while remaining:
            components += 1
            todo = [remaining.pop()]
            while todo:
                for v in neighbors[todo.pop()]:
                    if v in remaining:
                        remaining.remove(v)
                        todo.append(v)

        # -------------------------------------------------------------
        # Dispatcher Identification with Evidence-Based Dynamic Confidence
        # -------------------------------------------------------------
        back_edge_targets = Counter(tgt for src, tgt in back_edges)
        dispatcher_blocks = []

        # Return-fraction gate, calibrated on a labeled corpus
        # (bench/cff-corpus, cycle 8): a flattened dispatcher's case
        # blocks overwhelmingly return to it as their sole successor,
        # while a normal loop header with >=2 back-edges (continue /
        # nested loops, e.g. mingw printf float formatting) does not.
        # Measured: true CFF return_fraction 0.097-0.556; mingw/normal
        # false positives 0.000-0.045. Threshold 0.07 sits between.
        # A hand-written state machine (parser@O0, 0.409) is a genuine
        # dispatcher topology and remains flagged: declared limit.
        RETURN_FRACTION_MIN = 0.07
        for b in basic_blocks:
            b_id = b.get("id", 0)
            in_deg = b.get("in_degree", len(b.get("predecessors", [])))
            out_deg = b.get("out_degree", len(b.get("successors", [])))
            incoming_loops = back_edge_targets[b_id]
            return_blocks = sum(
                1 for x in basic_blocks
                if x.get("id", 0) != b_id and list(x.get("successors", [])) == [b_id]
            )
            return_fraction = return_blocks / max(n - 1, 1)

            if incoming_loops >= 2 and out_deg >= 2 and return_fraction >= RETURN_FRACTION_MIN:
                # Dynamic confidence based on loop convergence and fan-out
                conf = min(0.95, 0.65 + 0.10 * (min(incoming_loops, 4) - 1) + 0.05 * min(out_deg, 4))
                dispatcher_blocks.append({
                    "block_id": b_id,
                    "start": b.get("start"),
                    "in_degree": in_deg,
                    "out_degree": out_deg,
                    "incoming_back_edges": incoming_loops,
                    "return_blocks": return_blocks,
                    "return_fraction": round(return_fraction, 3),
                    "pattern": "dispatcher",
                    "confidence": round(conf, 2)
                })

        # Split-dispatcher (return-hub) shape, calibrated on the same
        # corpus (cycle 10): at -O0 the compiler splits the dispatcher
        # into a loop header (out>=2) and a return hub whose sole
        # successor is that header via the function's single back-edge,
        # while case blocks return to the hub, not the header. The
        # >=2-back-edge rule above misses it (flattened_big@O0 hub:
        # 21 return blocks, return_fraction 0.196; flattened_sum@O0:
        # 5, 0.263). Measured negatives: every hub-shaped candidate in
        # the 193 unobfuscated functions had <=2 return blocks
        # (nested-loop latches, mingw printf), so return_blocks >= 3
        # plus the same 0.07 fraction gate separates with no new FP.
        # Corpus after: TP=8 FN=1 FP=1, precision/recall 0.889; the
        # remaining FN (flattened_chain@O2, 6 blocks) is a collapsed
        # shape with no hub: declared limit.
        HUB_RETURN_BLOCKS_MIN = 3
        flagged = {d["block_id"] for d in dispatcher_blocks}
        by_id = {b.get("id", 0): b for b in basic_blocks}
        back_edge_set = set(back_edges)
        for b in basic_blocks:
            b_id = b.get("id", 0)
            succs = list(b.get("successors", []))
            if len(succs) != 1 or b_id in flagged:
                continue
            header_id = succs[0]
            if (b_id, header_id) not in back_edge_set:
                continue
            header = by_id.get(header_id, {})
            if len(header.get("successors", [])) < 2:
                continue
            return_blocks = sum(
                1 for x in basic_blocks
                if x.get("id", 0) != b_id and list(x.get("successors", [])) == [b_id]
            )
            return_fraction = return_blocks / max(n - 1, 1)
            if return_blocks < HUB_RETURN_BLOCKS_MIN or return_fraction < RETURN_FRACTION_MIN:
                continue
            conf = min(0.95, 0.65 + 0.05 * min(return_blocks, 6))
            dispatcher_blocks.append({
                "block_id": b_id,
                "start": b.get("start"),
                "in_degree": b.get("in_degree", len(b.get("predecessors", []))),
                "out_degree": 1,
                "incoming_back_edges": back_edge_targets[b_id],
                "return_blocks": return_blocks,
                "return_fraction": round(return_fraction, 3),
                "pattern": "split_return_hub",
                "header_block_id": header_id,
                "confidence": round(conf, 2)
            })

        cyclomatic = sum(indegree.values()) - n + 2 * components
        has_cff = len(dispatcher_blocks) > 0
        tree = components == 1 and max(indegree.values(), default=0) <= 1
        topology = ("FLATTENED_DISPATCHER" if has_cff else "CYCLIC_LOOP" if back_edges
                    else "ACYCLIC_TREE" if tree else "DAG")

        return {
            "block_count": n,
            "edge_count": edges,
            "cyclomatic_complexity": cyclomatic,
            "weak_components": components,
            "has_cff_backbone": has_cff,
            "dispatcher_blocks": dispatcher_blocks,
            "back_edges_count": len(back_edges),
            "back_edges": back_edges,
            "topology": topology
        }


# ============================================================================
# 5. P-CODE SSA & DEF-USE INVARIANT ANALYZER
# ============================================================================

class PcodeSSAAnalyzer:
    """
    Exploits Ghidra High P-Code Static Single Assignment (SSA) and Def-Use chains
    to mathematically prove algebraic invariant tautologies (opaque predicates).
    Requires full definition identity (address + sequence) and verified dead block reachability.
    Never claims deobfuscation without algebraic proof and dead basic block identification.
    """

    @classmethod
    def analyze_ssa_invariants(
        cls,
        pcode_ops: List[Dict[str, Any]],
        basic_blocks: Optional[List[Dict[str, Any]]] = None, *, allow_local=False
    ) -> Dict[str, Any]:
        # Mathematical invariance proof requires CFG topology to verify dead branch reachability.
        if not basic_blocks and not allow_local:
            return {
                "total_pcode_ops": len(pcode_ops),
                "evidence_dossiers_count": 0,
                "evidence_dossiers": [],
                "prunable_operations": [],
                "is_obfuscated": False
            }

        evidence_dossiers = []
        dead_op_indices = set()
        block_map = {b.get("id", idx): b for idx, b in enumerate(basic_blocks or [])}

        def storage(v):
            if isinstance(v, str) and v:
                return ("text", v)
            if not isinstance(v, dict):
                return None
            kind = v.get("kind")
            if kind == "register":
                name = str(v.get("name") or "").upper()
            elif kind == "unique":
                name = v.get("unique_id", v.get("offset"))
            else:
                return None
            if name is None or name == "":
                return None
            return (kind, name, v.get("size", 4))

        def _get_varnode_key(v):
            version = tuple(v.get(k) for k in ("def_id", "def_addr", "def_seq", "is_input")) if isinstance(v, dict) else ()
            return storage(v), version

        def _is_same_varnode(a, b):
            return storage(a) is not None and _get_varnode_key(a) == _get_varnode_key(b)

        for i, op in enumerate(pcode_ops):
            opcode = op.get("opcode", "").upper()
            inputs = op.get("inputs", [])
            output = op.get("output")

            if opcode in ("INT_XOR", "BOOL_XOR", "INT_SUB") and len(inputs) == 2:
                if _is_same_varnode(inputs[0], inputs[1]):
                    out_key = storage(output)
                    if out_key is None:
                        continue
                    out_seq = op.get("seq", i)
                    out_addr = op.get("address", "")
                    out_id = op.get("op_id", f"{out_addr}:{out_seq}" if out_addr else str(out_seq))

                    for j in range(i + 1, min(i + 16, len(pcode_ops))):
                        user_op = pcode_ops[j]
                        u_opcode = user_op.get("opcode", "").upper()
                        u_inputs = user_op.get("inputs", [])

                        if op.get("block_id") is not None and op["block_id"] != user_op.get("block_id"):
                            break
                        if storage(user_op.get("output")) == out_key:
                            break
                        if u_opcode in {"BRANCH", "BRANCHIND", "CALL", "CALLIND", "RETURN"}:
                            break
                        if u_opcode == "CBRANCH" and len(u_inputs) != 2:
                            break
                        if u_opcode == "CBRANCH":
                            cond = u_inputs[1]
                            if storage(cond) != out_key:
                                break
                            is_def_match = True
                            if isinstance(cond, dict):
                                for field, expected in (("def_id", out_id), ("def_seq", out_seq),
                                                        ("def_addr", out_addr)):
                                    if cond.get(field) is not None and cond[field] != expected:
                                        is_def_match = False
                                if cond.get("is_input"):
                                    is_def_match = False
                            if not is_def_match:
                                break
                            if not basic_blocks and allow_local:
                                if op.get("block_id") != user_op.get("block_id"):
                                    break
                                evidence_dossiers.append({
                                    "predicate_type": "ALGEBRAIC_ZERO_CBRANCH_OPAQUE",
                                    "generator_index": i, "cbranch_index": j,
                                    "guaranteed_condition": "ALWAYS_EVALUATES_TO_ZERO",
                                    "scope": "local_condition_only"
                                })
                                dead_op_indices.add(j)
                                break

                            cbranch_block_id = user_op.get("block_id", -1)
                            target_block_id = None
                            target_addr = None

                            if cbranch_block_id in block_map:
                                blk = block_map[cbranch_block_id]
                                target_block_id = blk.get("true_out")
                                if target_block_id in block_map:
                                    target_addr = block_map[target_block_id].get("start")

                            if target_block_id is None or target_addr is None:
                                break
                            dest = u_inputs[0]
                            if isinstance(dest, dict) and dest.get("kind") == "ram":
                                if str(dest.get("offset")).lower() != str(target_addr).lower():
                                    break

                            evidence_dossiers.append({
                                "finding_type": "PROVEN_OPAQUE_PREDICATE",
                                "predicate_type": "ALGEBRAIC_ZERO_CBRANCH_OPAQUE",
                                "generator_seq": out_seq,
                                "generator_address": out_addr,
                                "generator_opcode": opcode,
                                "cbranch_seq": user_op.get("seq", j),
                                "cbranch_address": user_op.get("address"),
                                "algebraic_proof": (
                                    f"{opcode}({_get_varnode_key(inputs[0])}, {_get_varnode_key(inputs[1])}) "
                                    f"determines condition=0 in SSA. CBRANCH is NEVER taken."
                                ),
                                "scope": "untaken_edge_only",
                                "block_unreachable_established": False,
                                "dead_block_id": target_block_id,
                                "dead_block_address": target_addr,
                                "confidence": 0.98,
                                "severity": "HIGH",
                                "remediation_proposal": "Replace CBRANCH with unconditional jump to fallthrough block."
                            })
                            dead_op_indices.add(j)
                            break

        if allow_local and not basic_blocks:
            from binary_patterns import pcode_parity
            evidence_dossiers.extend(pcode_parity(pcode_ops))
        return {
            "total_pcode_ops": len(pcode_ops),
            "evidence_dossiers_count": len(evidence_dossiers),
            "evidence_dossiers": evidence_dossiers,
            "prunable_operations": sorted(list(dead_op_indices)),
            "is_obfuscated": len(evidence_dossiers) > 0
        }


# ============================================================================
# 6. P-CODE DEAD CODE & OPAQUE PREDICATE SIMPLIFIER (LEGACY & COMPAT)
# ============================================================================

class PcodeDeobfuscator:
    """
    Identifies algebraic dead code and opaque predicate cascades at the P-code level
    using both SSA Def-Use analysis and canonical pattern sweeps.
    """

    @classmethod
    def detect_opaque_predicates(
        cls,
        pcode_ops: List[Dict[str, Any]],
        basic_blocks: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        result = PcodeSSAAnalyzer.analyze_ssa_invariants(pcode_ops, basic_blocks, allow_local=True)
        return {"total_pcode_ops": result["total_pcode_ops"],
                "opaque_predicates_count": result["evidence_dossiers_count"],
                "detected_predicates": result["evidence_dossiers"],
                "prunable_operations": result["prunable_operations"],
                "is_obfuscated": result["is_obfuscated"]}

    @classmethod
    def analyze_function(
        cls,
        pcode_ops: List[Dict[str, Any]],
        basic_blocks: Optional[List[Dict[str, Any]]] = None
    ) -> Dict[str, Any]:
        """Analyzes a P-code function for opaque predicates, dead code, and dispatcher cascades."""
        return cls.detect_opaque_predicates(pcode_ops, basic_blocks)


# ============================================================================
# 7. GHIDRA DATABASE MUTATION & ANNOTATION PLANNER
# ============================================================================

class GhidraAnnotationPlanner:
    """
    Constructs type-safe JSON-RPC payloads for mutating Ghidra's Program Database
    (set_address_name, annotate_native_function, set_comment) on Windows.

    SEPARATION OF DETECTION FROM MODIFICATION:
    - Evidence dossiers require mathematical invariant proof.
    - User/Imported function names are strictly preserved.
    - Placeholder names (FUN_...) are only renamed when proven with confidence >= 0.90.
    """

    @staticmethod
    def build_rename_plan(address: str, new_name: str) -> Dict[str, Any]:
        return {
            "method": "set_address_name",
            "params": {
                "address": address,
                "name": new_name
            }
        }

    @staticmethod
    def build_function_annotation_plan(
        address: str,
        name: str,
        return_type: str = "void",
        parameters: Optional[List[Dict[str, str]]] = None,
        comment: Optional[str] = None
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "address": address,
            "name": name,
            "return_type": return_type,
            "parameters": parameters or [],
        }
        if comment:
            payload["comment"] = comment
        return {
            "method": "annotate_native_function",
            "params": payload
        }

    @staticmethod
    def build_hybrid_c_struct(
        struct_name: str,
        tensor_names: List[str],
        tensor_shapes: List[List[int]]
    ) -> str:
        """
        Synthesizes a C header struct to define embedded AI models inside Ghidra's C Decompiler.
        """
        lines = ["// Auto-generated by Bintra Hybrid Type Synthesizer", f"typedef struct {struct_name} {{"]
        lines.append("    uint32_t magic_header;")
        lines.append("    uint32_t tensor_count;")
        for i, (t_name, shape) in enumerate(zip(tensor_names, tensor_shapes)):
            shape_str = "x".join(str(d) for d in shape)
            sanitized = "".join(c if c.isalnum() else "_" for c in t_name)
            lines.append(f"    float* tensor_{sanitized}; // Shape: [{shape_str}]")
        lines.append(f"}} {struct_name};")
        return "\n".join(lines)

    @classmethod
    def analyze_program_export(cls, payload: Union[Dict[str, Any], str, Any]) -> Dict[str, Any]:
        """
        Analyzes full Ghidra exported program payload containing multiple functions:
        - Runs ControlFlowGraphAnalyzer on each function.
        - Runs PcodeSSAAnalyzer on Def-Use chains.
        - Calculates 64-D continuous semantic embedding and effective rank.
        - Produces verified mutation actions (rename_actions, comment_actions, evidence_dossiers).
        Supports in-memory dicts, .json, .jsonl, and .db via GhidraExportStore.
        """
        if isinstance(payload, str) or hasattr(payload, "__fspath__"):
            fpath_str = str(payload)
            if fpath_str.endswith(".json") and os.path.exists(fpath_str):
                with open(fpath_str, "r", encoding="utf-8", errors="replace") as f:
                    payload = json.load(f)
            else:
                import importlib
                store_mod = importlib.import_module("ghidra_export_store")
                payload = store_mod.GhidraExportStore.from_path(payload)

        if hasattr(payload, "iter_functions"):
            functions = payload.iter_functions()
        elif isinstance(payload, dict):
            functions = payload.get("functions", [])
        else:
            functions = []

        rename_actions = []
        comment_actions = []
        all_evidence_dossiers = []
        total_opaque = 0
        total_cff = 0
        analyzed_functions = 0
        obfuscated_functions = 0
        total_functions = 0
        skipped_without_pcode = 0

        for func in functions:
            if not isinstance(func, dict):
                skipped_without_pcode += 1
                continue
            total_functions += 1
            name = str(func.get("name", "unknown"))
            entry_point = func.get("entry_point", "0x0")
            pcode_ops = func.get("pcode_ops", []) if isinstance(func.get("pcode_ops", []), list) else []
            basic_blocks = func.get("basic_blocks", []) if isinstance(func.get("basic_blocks", []), list) else []

            if not pcode_ops:
                skipped_without_pcode += 1
                continue

            analyzed_functions += 1

            cfg_report = ControlFlowGraphAnalyzer.analyze_cfg(basic_blocks)
            ssa_report = PcodeSSAAnalyzer.analyze_ssa_invariants(pcode_ops, basic_blocks)
            vec_info = PcodeVectorizer.vectorize_pcode_ops(pcode_ops)

            dossiers = ssa_report.get("evidence_dossiers", [])
            has_cff = cfg_report.get("has_cff_backbone", False)

            if dossiers:
                total_opaque += len(dossiers)
                all_evidence_dossiers.extend(dossiers)

            if has_cff:
                total_cff += 1

            is_placeholder_name = name.startswith("FUN_") or name.startswith("sub_")
            should_rename = False
            new_name = name

            # Strict policy: ONLY rename if an opaque predicate is mathematically proven with dead block identification.
            # NEVER auto-rename based on loop topology heuristics alone!
            if is_placeholder_name and dossiers and dossiers[0].get("confidence", 0) >= 0.90:
                new_name = f"Bintra_Deob_{name}"
                should_rename = True

            if should_rename and new_name != name:
                rename_actions.append({
                    "action": "rename",
                    "address": entry_point,
                    "original_name": name,
                    "name": new_name,
                    "confidence": dossiers[0]["confidence"],
                    "rationale": "Renamed placeholder function based on mathematically proven SSA opaque predicate evidence."
                })

            if dossiers or has_cff:
                obfuscated_functions += 1
                comment_lines = [
                    "[Bintra Evidence-Based Semantic Deobfuscation]",
                    f"- High P-code Ops: {len(pcode_ops)} | Basic Blocks: {cfg_report['block_count']}",
                    f"- Cyclomatic Complexity: {cfg_report['cyclomatic_complexity']}",
                    f"- Effective Spectral Rank: {vec_info.get('effective_rank', 1.0):.4f}",
                ]
                if has_cff:
                    dispatchers = [d['block_id'] for d in cfg_report['dispatcher_blocks']]
                    comment_lines.append(f"- CFF Backbone: Dispatcher Blocks {dispatchers} (BackEdges>=2, Out-Deg>=2, ReturnFraction>=0.07)")
                if dossiers:
                    comment_lines.append(f"- Proven Algebraic Invariants: {len(dossiers)}")
                    for idx, dos in enumerate(dossiers[:3]):
                        comment_lines.append(f"  [{idx+1}] Proof: {dos['algebraic_proof']}")
                        if dos.get('dead_block_address'):
                            comment_lines.append(f"      Dead Target: {dos['dead_block_address']} (Block {dos['dead_block_id']})")
                        patch_text = dos.get('remediation_proposal') or dos.get('verifiable_patch', 'N/A')
                        comment_lines.append(f"      Patch: {patch_text}")

                comment_actions.append({
                    "action": "plate_comment",
                    "address": entry_point,
                    "comment": "\n".join(comment_lines)
                })

        return {
            "program_name": payload.get("program_name", "unknown"),
            "image_base": payload.get("image_base", "0x0"),
            "analyzed_functions": analyzed_functions,
            "total_functions": total_functions,
            "skipped_without_pcode": skipped_without_pcode,
            "obfuscated_functions": obfuscated_functions,
            "opaque_predicates_total": total_opaque,
            "cff_backbones_total": total_cff,
            "evidence_dossiers": all_evidence_dossiers,
            "rename_actions": rename_actions,
            "comment_actions": comment_actions,
            "summary": (
                f"Analyzed {analyzed_functions} functions: {total_opaque} proven invariant tautologies, "
                f"{total_cff} CFF backbones, {len(rename_actions)} verified rename recommendations."
            )
        }


# ---------------------------------------------------------------------------
# Phase 2A Upgrades: WL-CFG Hashing & Deep Ghidra Call-Graph / Data-Flow
# ---------------------------------------------------------------------------

import hashlib as _hashlib
from collections import deque as _deque


class WeisfeilerLehmanCfgHasher:
    """
    Deterministic 2-iteration Weisfeiler-Lehman (WL) CFG Subtree Hasher.
    Encodes control-flow topology + per-block P-Code opcode multisets into an
    order-invariant structural fingerprint for cross-compiler & diffing tasks.
    """

    def __init__(self, iterations: int = 2):
        self.iterations = max(1, int(iterations))

    def compute_wl_hash(
        self,
        basic_blocks: Optional[List[Dict[str, Any]]] = None,
        pcode_ops: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        bbs = basic_blocks or []
        if not bbs:
            # Fallback to ordered P-Code opcode fingerprint if no basic_blocks provided
            ops = [str(op.get("opcode", "")).upper() for op in (pcode_ops or [])]
            sig = "|".join(ops)
            return _hashlib.sha256(f"FLAT:{len(ops)}:{sig}".encode("utf-8")).hexdigest()[:24]

        # Build adjacency & initial node labels
        node_ids: List[str] = []
        adj: Dict[str, List[str]] = {}
        labels: Dict[str, str] = {}

        for idx, bb in enumerate(bbs):
            nid = str(bb.get("id", bb.get("start_address", idx)))
            node_ids.append(nid)
            succs = [str(s) for s in bb.get("successors", bb.get("out_edges", []))]
            adj[nid] = succs
            bb_ops = bb.get("pcode_ops", [])
            if bb_ops:
                op_sig = ",".join(sorted(str(o.get("opcode", "")).upper() for o in bb_ops))
            else:
                op_sig = f"n{bb.get('op_count', bb.get('instruction_count', 0))}"
            labels[nid] = f"d{len(succs)}:{op_sig}"

        # WL label refinement rounds
        for _ in range(self.iterations):
            new_labels: Dict[str, str] = {}
            for nid in node_ids:
                neigh = sorted(labels.get(s, "EXT") for s in adj.get(nid, []))
                combined = f"{labels[nid]}->[{','.join(neigh)}]"
                new_labels[nid] = _hashlib.sha256(combined.encode("utf-8")).hexdigest()[:12]
            labels = new_labels

        canonical_multiset = "|".join(sorted(labels.values()))
        return _hashlib.sha256(f"WL{self.iterations}:{len(node_ids)}:{canonical_multiset}".encode("utf-8")).hexdigest()[:24]


class GhidraDeepAnalyzer:
    """
    Strictly read-only deep analyzer for enriched Ghidra exports & live bridge data:
      1. Call-Graph & XREF topology + sensitive API import reachability paths.
      2. Intra-procedural High P-Code SSA data-flow / taint slice summary.
      3. Decompiler C AST / pseudocode & local variable correlation.
      4. Pure-Python MSVC C++ symbol demangling for native Windows binaries.
    """

    from ghidra_export_store import SENSITIVE_API_PATTERNS  # single source of truth

    @staticmethod
    def demangle_msvc_symbol(sym: str) -> str:
        """
        Pure-Python zero-dependency MSVC C++ symbol demangler.
        Recovers namespaces, classes, methods, constructors, destructors, operators,
        template instantiations, compound struct/class/enum types, pointer-to-pointer chains,
        return types, and parameter lists from Microsoft mangled identifiers (e.g. ?Func@Class@@...).
        Returns the original symbol untouched if not mangled or on parse anomaly.
        """
        if not isinstance(sym, str) or not sym.startswith("?"):
            return sym

        type_map = {
            "X": "void", "_N": "bool", "D": "char", "C": "signed char", "E": "unsigned char",
            "F": "short", "G": "unsigned short", "H": "int", "I": "unsigned int",
            "J": "long", "K": "unsigned long", "_J": "__int64", "_K": "unsigned __int64",
            "_W": "wchar_t", "M": "float", "N": "double",
        }

        def _parse_single_type(s: str, pos: int) -> Tuple[str, int]:
            ptr_mods = []
            while pos < len(s):
                if s.startswith("PEA", pos):
                    ptr_mods.append("*")
                    pos += 3
                elif s.startswith("PEB", pos):
                    ptr_mods.append(" const*")
                    pos += 3
                elif s.startswith("AEA", pos):
                    ptr_mods.append("&")
                    pos += 3
                elif s.startswith("AEB", pos):
                    ptr_mods.append(" const&")
                    pos += 3
                elif s.startswith("PA", pos):
                    ptr_mods.append("*")
                    pos += 2
                elif s.startswith("PB", pos):
                    ptr_mods.append(" const*")
                    pos += 2
                else:
                    break

            # Compound class / struct / enum
            if s.startswith("V", pos) or s.startswith("U", pos):
                pos += 1
                name, pos = _parse_name_or_template(s, pos)
                base = name
            elif s.startswith("W4", pos):
                pos += 2
                name, pos = _parse_name_or_template(s, pos)
                base = name
            elif s.startswith("?$", pos):
                name, pos = _parse_name_or_template(s, pos)
                base = name
            else:
                matched_basic = False
                for k in sorted(type_map.keys(), key=len, reverse=True):
                    if s.startswith(k, pos):
                        base = type_map[k]
                        pos += len(k)
                        matched_basic = True
                        break
                if not matched_basic:
                    base = "void"
                    pos += 1

            res = base + "".join(ptr_mods)
            return res, pos

        def _parse_name_or_template(s: str, pos: int) -> Tuple[str, int]:
            if s.startswith("?$", pos):
                pos += 2
                at_idx = s.find("@", pos)
                if at_idx == -1:
                    return s[pos:], len(s)
                tmpl_name = s[pos:at_idx]
                pos = at_idx + 1
                args = []
                while pos < len(s) and not s.startswith("@", pos):
                    if s.startswith("$0", pos):
                        end = s.find("@", pos)
                        if end == -1:
                            val = s[pos+2:]
                            pos = len(s)
                        else:
                            val = s[pos+2:end]
                            pos = end + 1
                        args.append(val)
                    else:
                        arg_type, pos = _parse_single_type(s, pos)
                        args.append(arg_type)
                        if pos < len(s) and s[pos] == "@":
                            pos += 1
                if pos < len(s) and s[pos] == "@":
                    pos += 1
                return f"{tmpl_name}<{', '.join(args)}>", pos
            else:
                end = s.find("@@", pos)
                end_at = s.find("@", pos)
                if end != -1 and (end_at == -1 or end <= end_at):
                    name = s[pos:end].replace("@", "::")
                    return name, end + 2
                elif end_at != -1:
                    name = s[pos:end_at]
                    return name, end_at + 1
                else:
                    return s[pos:], len(s)

        try:
            s = sym[1:]
            is_ctor = False
            is_dtor = False
            op_name = None

            if s.startswith("?0"):
                is_ctor = True
                s = s[2:]
            elif s.startswith("?1"):
                is_dtor = True
                s = s[2:]
            elif s.startswith("?_U"):
                op_name = "operator new[]"
                s = s[3:]
            elif s.startswith("?_V"):
                op_name = "operator delete[]"
                s = s[3:]
            elif s.startswith("?4"):
                op_name = "operator="
                s = s[2:]
            elif s.startswith("?8"):
                op_name = "operator=="
                s = s[2:]
            elif s.startswith("?9"):
                op_name = "operator!="
                s = s[2:]

            tokens: List[str] = []
            pos = 0
            while pos < len(s):
                if (
                    s.startswith("QEAA", pos) or s.startswith("QEBA", pos) or
                    s.startswith("YAA", pos) or s.startswith("YCA", pos) or
                    s.startswith("QAE", pos) or s.startswith("QBE", pos)
                ):
                    break
                if s.startswith("@", pos):
                    pos += 1
                    if pos < len(s) and s[pos] == "@":
                        pos += 1
                    break
                token, pos = _parse_name_or_template(s, pos)
                if token:
                    tokens.append(token)

            rest = s[pos:]
            if not tokens:
                return sym

            if is_ctor:
                qualifiers = tokens
                fn_name = qualifiers[0] if qualifiers else "Ctor"
                ret = ""
            elif is_dtor:
                qualifiers = tokens
                fn_name = "~" + (qualifiers[0] if qualifiers else "Dtor")
                ret = ""
            elif op_name:
                fn_name = op_name
                qualifiers = tokens
                ret = None
            else:
                fn_name = tokens[0]
                qualifiers = tokens[1:]
                ret = None

            full_qual = "::".join(reversed(qualifiers))
            full_fn = f"{full_qual}::{fn_name}" if full_qual else fn_name

            idx = 0
            while idx < len(rest) and rest[idx] in "QIAESUYB@":
                idx += 1

            if ret is None:
                ret, idx = _parse_single_type(rest, idx)

            params = []
            if rest.startswith("XZ", idx) or rest.startswith("Z", idx):
                params = ["void"]
            else:
                while idx < len(rest) and not rest.startswith("@Z", idx) and not rest.startswith("Z", idx):
                    if rest[idx] == "@":
                        idx += 1
                        continue
                    p, idx = _parse_single_type(rest, idx)
                    params.append(p)
                    if idx >= len(rest) or rest[idx] == "@":
                        idx += 1
                        break
            p_str = ", ".join(params) if params else "void"
            res = f"{ret} {full_fn}({p_str})".strip()
            return res if res else sym
        except Exception:
            return sym

    def build_call_graph_and_xrefs(
        self, export_data: Union[Dict[str, Any], str, Any], target_function: Optional[str] = None, max_depth: int = 4
    ) -> Dict[str, Any]:
        if isinstance(export_data, str) or hasattr(export_data, "__fspath__"):
            fpath_str = str(export_data)
            if fpath_str.endswith(".json") and os.path.exists(fpath_str):
                from security import SafeFileAccess
                export_data = json.loads(SafeFileAccess.read_text(fpath_str))
            else:
                import importlib
                store_mod = importlib.import_module("ghidra_export_store")
                with store_mod.GhidraExportStore.from_path(export_data) as store:
                    if getattr(store, "is_sqlite", False):
                        return store.build_call_graph_and_xrefs(target_function=target_function, max_depth=max_depth)
                    export_data = store.to_dict()

        if hasattr(export_data, "build_call_graph_and_xrefs") and getattr(export_data, "is_sqlite", False):
            return export_data.build_call_graph_and_xrefs(target_function=target_function, max_depth=max_depth)

        if hasattr(export_data, "to_dict"):
            export_data = export_data.to_dict()

        funcs = export_data.get("functions", []) if isinstance(export_data, dict) else []
        if not isinstance(funcs, list):
            funcs = []
        funcs = [f for f in funcs if isinstance(f, dict)]
        max_depth = max(0, int(max_depth)) if isinstance(max_depth, (int, float)) and not isinstance(max_depth, bool) else 4

        from ghidra_export_store import is_sensitive_api, normalize_addr_key

        callers_of: Dict[str, List[str]] = {}
        callees_of: Dict[str, List[str]] = {}
        indirect_calls: List[Dict[str, Any]] = []
        xref_records: List[Dict[str, Any]] = []
        name_by_addr: Dict[str, str] = {}
        addr_by_name: Dict[str, str] = {}
        duplicate_names = 0
        for fn in funcs:
            addr = str(fn.get("entry_point", fn.get("address", "")))
            name = str(fn.get("name", addr))
            addr_by_name.setdefault(name, addr)
            key = normalize_addr_key(addr)
            if key:
                name_by_addr[key] = name
            if name in callees_of:
                duplicate_names += 1
            callees_of.setdefault(name, [])

        def _resolve(callee: str) -> str:
            key = normalize_addr_key(callee)
            return name_by_addr.get(key, callee) if key else callee

        for fn in funcs:
            fn_name = str(fn.get("name", fn.get("entry_point", "unknown")))
            fn_addr = str(fn.get("entry_point", fn.get("address", "0x0")))
            raw = fn.get("callees", [])
            raw_callees = [str(c) for c in raw] if isinstance(raw, list) else []
            ops = fn.get("pcode_ops", [])
            for op in ops if isinstance(ops, list) else []:
                if not isinstance(op, dict):
                    continue
                opcode = str(op.get("opcode", "")).upper()
                if opcode == "CALL":
                    tgt = op.get("target_name") or op.get("target_address")
                    if tgt and str(tgt) not in raw_callees:
                        raw_callees.append(str(tgt))
                elif opcode == "CALLIND":
                    indirect_calls.append({
                        "function": fn_name,
                        "address": op.get("address", fn_addr),
                        "inputs": op.get("inputs", []) if isinstance(op.get("inputs", []), list) else [],
                    })
            # Resolve address callees to names and dedup; duplicate-named
            # functions merge instead of overwriting (cycle 4).
            for c in raw_callees:
                c_name = _resolve(c)
                if c_name not in callees_of[fn_name]:
                    callees_of[fn_name].append(c_name)
                callers_of.setdefault(c_name, [])
                if fn_name not in callers_of[c_name]:
                    callers_of[c_name].append(fn_name)
            xrefs = fn.get("xrefs", [])
            for xr in xrefs if isinstance(xrefs, list) else []:
                if not isinstance(xr, dict):
                    continue
                xref_records.append({
                    "function": fn_name,
                    "from": xr.get("from", fn_addr),
                    "to": xr.get("to", ""),
                    "type": xr.get("type", "UNCONDITIONAL_CALL"),
                    "symbol": xr.get("symbol", ""),
                })

        # Upstream callers only after the full pass: previously order-
        # dependent (helper listed before main reported no upstream).
        api_reachability: List[Dict[str, Any]] = []
        for fn_name, dests in callees_of.items():
            for c in dests:
                if is_sensitive_api(c):
                    api_reachability.append({
                        "api": c,
                        "direct_caller": fn_name,
                        "caller_address": addr_by_name.get(fn_name, ""),
                        "upstream_callers": callers_of.get(fn_name, [])[:10],
                        "upstream_callers_truncated": len(callers_of.get(fn_name, [])) > 10,
                    })

        subgraph = None
        if target_function:
            root = _resolve(str(target_function))
            found = root in callees_of
            visited = {root} if found else set()
            q = _deque([(root, 0)]) if found else _deque()
            edges: List[Dict[str, Any]] = []
            while q:
                curr, d = q.popleft()
                if d >= max_depth:
                    continue
                for nxt in callees_of.get(curr, []):
                    edges.append({"from": curr, "to": nxt, "depth": d + 1})
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append((nxt, d + 1))
            subgraph = {
                "root": root,
                "requested_root": target_function,
                "target_found": found,
                "max_depth": max_depth,
                "reachable_nodes": sorted(visited),
                "edges": edges,
            }

        return {
            "status": "ok",
            "functions_indexed": len(funcs),
            "duplicate_function_names": duplicate_names,
            "call_edges_count": sum(len(v) for v in callees_of.values()),
            "indirect_calls_count": len(indirect_calls),
            "indirect_calls_sample": indirect_calls[:50],
            "indirect_calls_truncated": len(indirect_calls) > 50,
            "xrefs_count": len(xref_records),
            "xrefs_sample": xref_records[:100],
            "xrefs_truncated": len(xref_records) > 100,
            "sensitive_api_reachability": api_reachability[:50],
            "sensitive_api_reachability_count": len(api_reachability),
            "sensitive_api_reachability_truncated": len(api_reachability) > 50,
            "callees_map": {k: v for k, v in list(callees_of.items())[:100]},
            "callees_map_truncated": len(callees_of) > 100,
            "callers_map": {k: v for k, v in list(callers_of.items())[:100]},
            "callers_map_truncated": len(callers_of) > 100,
            "target_subgraph": subgraph,
            "epistemic_classification": "GHIDRA_STATIC_TOPOLOGY_PARSE",
        }

    @staticmethod
    def _parse_hex_or_int(val: Any) -> Optional[int]:
        if isinstance(val, int) and not isinstance(val, bool):
            return val
        if isinstance(val, str):
            s = val.strip().lower()
            if s.startswith("0x"):
                try:
                    return int(s, 16)
                except ValueError:
                    return None
            try:
                return int(s)
            except ValueError:
                return None
        return None

    @staticmethod
    def _varnode_key_and_tokens(vn: Any) -> Tuple[str, List[str]]:
        """Normalizes string or Ghidra Varnode dict into `(ssa_key, token_strings)`."""
        if vn is None:
            return "", []
        if isinstance(vn, dict):
            tokens: List[str] = []
            for k in ("name", "repr", "def_id", "offset"):
                val = vn.get(k)
                if val is not None and str(val):
                    tokens.append(str(val))
            kind = str(vn.get("kind") or "")
            if vn.get("def_id"):
                ssa_key = str(vn["def_id"])
            elif kind == "unique" and vn.get("unique_id") is not None:
                ssa_key = f"u:{vn['unique_id']}"
            elif kind == "register" and vn.get("name"):
                ssa_key = f"reg:{vn['name']}"
            elif vn.get("repr"):
                ssa_key = str(vn["repr"])
            elif vn.get("name"):
                ssa_key = str(vn["name"])
            else:
                ssa_key = json.dumps(vn, sort_keys=True, ensure_ascii=False)
            return ssa_key, tokens
        s = str(vn)
        return s, ([s] if s else [])

    @classmethod
    def _reg_family_for(cls, reg: Optional[str]) -> Set[str]:
        if not reg:
            return set()
        r = str(reg).upper().strip()
        fams = [
            {"EAX", "RAX", "AX", "AL", "AH"},
            {"EBX", "RBX", "BX", "BL", "BH"},
            {"ECX", "RCX", "CX", "CL", "CH"},
            {"EDX", "RDX", "DX", "DL", "DH"},
            {"ESI", "RSI", "SI", "SIL"},
            {"EDI", "RDI", "DI", "DIL"},
            {"ESP", "RSP", "SP", "SPL"},
            {"EBP", "RBP", "BP", "BPL"},
            {"EIP", "RIP", "IP"},
            {"R8", "R8D", "R8W", "R8B"}, {"R9", "R9D", "R9W", "R9B"},
            {"R10", "R10D", "R10W", "R10B"}, {"R11", "R11D", "R11W", "R11B"},
            {"R12", "R12D", "R12W", "R12B"}, {"R13", "R13D", "R13W", "R13B"},
            {"R14", "R14D", "R14W", "R14B"}, {"R15", "R15D", "R15W", "R15B"},
        ]
        for fam in fams:
            if r in fam:
                return fam
        return {r}

    def slice_data_flow(
        self,
        func_data: Dict[str, Any],
        target_var: Optional[str] = None,
        target_address: Optional[Union[int, str, List[Any], Tuple[Any, ...]]] = None,
        target_register: Optional[str] = None,
        image_base: Optional[Union[int, str]] = None,
    ) -> Dict[str, Any]:
        """
        Intra-procedural High P-Code SSA backward/forward def-use slice & taint summary.
        Tracks where pointers/values originate (PARAM/LOAD/CALL) and where they flow (STORE/CALL/CBRANCH/RETURN).
        When `target_address` (fault VA or RVA) and/or `target_register` are supplied, seeds
        the backward slice directly from the sink/operation matching that crash instruction.
        """
        import re as _re
        if not isinstance(func_data, dict):
            func_data = {}
        ops = func_data.get("pcode_ops", [])
        if not isinstance(ops, list):
            ops = []
        fn_name = str(func_data.get("name", func_data.get("entry_point", "unknown")))
        base_int = self._parse_hex_or_int(image_base)

        candidate_addrs: Set[int] = set()
        raw_targets = target_address if isinstance(target_address, (list, tuple, set)) else [target_address]
        for t_a in raw_targets:
            parsed = self._parse_hex_or_int(t_a)
            if parsed is not None:
                candidate_addrs.add(parsed)
                if base_int and parsed < base_int:
                    candidate_addrs.add(base_int + parsed)
                elif base_int and parsed >= base_int:
                    candidate_addrs.add(parsed - base_int)

        reg_set = self._reg_family_for(target_register)

        # All definitions per key, in program order: a redefined register
        # must slice to the def reaching the anchor, not the last def.
        defs: Dict[str, List[Dict[str, Any]]] = {}
        uses: Dict[str, List[int]] = {}
        sinks: List[Dict[str, Any]] = []
        sources: List[Dict[str, Any]] = []
        op_records: List[Dict[str, Any]] = []

        for idx, op in enumerate(ops):
            if not isinstance(op, dict):
                continue
            opcode = str(op.get("opcode", "")).upper()
            out_v = op.get("output")
            raw_inputs = op.get("inputs", []) or []
            if isinstance(raw_inputs, (str, dict)):
                raw_inputs = [raw_inputs]
            elif not isinstance(raw_inputs, list):
                raw_inputs = []
            in_keys: List[str] = []
            in_tokens: List[str] = []
            for v in raw_inputs:
                k, toks = self._varnode_key_and_tokens(v)
                in_keys.append(k)
                in_tokens.extend(toks if toks else ([k] if k else []))

            out_key, out_tokens = self._varnode_key_and_tokens(out_v)
            op_addr = op.get("address")

            op_rec = {
                "op_index": idx,
                "opcode": opcode,
                "address": op_addr,
                "inputs": in_tokens if in_tokens else in_keys,
                "input_keys": in_keys,
                "output": out_tokens[0] if out_tokens else out_key,
                "output_key": out_key,
                "output_tokens": out_tokens,
            }
            op_records.append(op_rec)

            if out_v is not None and out_key:
                def_entry = {
                    "op_index": idx,
                    "opcode": opcode,
                    "inputs": in_tokens if in_tokens else in_keys,
                    "input_keys": in_keys,
                    "output": op_rec["output"],
                    "output_tokens": out_tokens,
                    "address": op_addr,
                }
                defs.setdefault(out_key, []).append(def_entry)
                for alt_t in out_tokens:
                    if alt_t != out_key:
                        defs.setdefault(alt_t, []).append(def_entry)
                if opcode in ("LOAD", "CALL", "CALLIND") or "param" in out_key.lower():
                    sources.append({
                        "var": op_rec["output"],
                        "var_key": out_key,
                        "inputs": op_rec["inputs"],
                        "op_index": idx,
                        "opcode": opcode,
                        "address": op_addr,
                    })

            for iv_key, iv_disp in zip(in_keys, op_rec["inputs"]):
                if iv_key:
                    uses.setdefault(iv_key, []).append(idx)
                if iv_disp and iv_disp != iv_key:
                    uses.setdefault(iv_disp, []).append(idx)

            if opcode in ("STORE", "CALL", "CALLIND", "CBRANCH", "RETURN"):
                sink_rec = {
                    "op_index": idx,
                    "opcode": opcode,
                    "address": op_addr,
                    "inputs": op_rec["inputs"],
                    "input_keys": in_keys,
                    "output": op_rec["output"] if out_v is not None else None,
                    "target": op.get("target_name") or op.get("target_address"),
                }
                sinks.append(sink_rec)

        def _tokens_match_reg(tokens: List[str]) -> bool:
            if not reg_set:
                return False
            for t in tokens:
                words = set(_re.findall(r"[A-Za-z0-9_]+", str(t).upper()))
                if words & reg_set:
                    return True
            return False

        # Select slice seed: explicit target_var > sink/op matching target_address (+ register) > fallback sinks[0]
        seed_vars: List[str] = []
        sliced_from_addr = None
        sliced_from_op_idx = None
        slice_anchor_matched = False

        target_var_found = None
        if target_var:
            seed_vars.append(target_var)
            target_var_found = target_var in defs or target_var in uses
            slice_anchor_matched = bool(target_var_found)
        elif candidate_addrs:
            matching_sinks = [
                s for s in sinks
                if (self._parse_hex_or_int(s.get("address")) in candidate_addrs)
            ]
            chosen_sink = None
            if matching_sinks:
                reg_hits = [s for s in matching_sinks if _tokens_match_reg(s.get("inputs", []) + ([s["output"]] if s.get("output") else []))]
                chosen_sink = reg_hits[0] if reg_hits else matching_sinks[0]
            if chosen_sink:
                seed_vars.extend([k for k in (chosen_sink.get("input_keys") or chosen_sink.get("inputs", [])) if k])
                sliced_from_addr = chosen_sink.get("address")
                sliced_from_op_idx = chosen_sink.get("op_index")
                slice_anchor_matched = True
            else:
                matching_ops = [
                    r for r in op_records
                    if (self._parse_hex_or_int(r.get("address")) in candidate_addrs)
                ]
                chosen_op = None
                if matching_ops:
                    reg_hits = [r for r in matching_ops if _tokens_match_reg(r.get("inputs", []) + r.get("output_tokens", []))]
                    chosen_op = reg_hits[0] if reg_hits else matching_ops[0]
                if chosen_op:
                    seed_vars.extend([k for k in (chosen_op.get("input_keys") or chosen_op.get("inputs", [])) if k])
                    sliced_from_addr = chosen_op.get("address")
                    sliced_from_op_idx = chosen_op.get("op_index")
                    slice_anchor_matched = True

        if not seed_vars and sinks and not target_var:
            fallback = sinks[0]
            seed_vars.extend([k for k in (fallback.get("input_keys") or fallback.get("inputs", []))[:2] if k])
            sliced_from_addr = fallback.get("address")
            sliced_from_op_idx = fallback.get("op_index")

        # Anchor bound: definitions at/after the anchor op cannot reach it.
        anchor_bound = sliced_from_op_idx if sliced_from_op_idx is not None else len(ops)
        seed_ambiguous = any(len(defs.get(v, [])) > 1 for v in seed_vars) and sliced_from_op_idx is None
        slice_chain: List[Dict[str, Any]] = []
        visited_vars: Set[Any] = set()
        worklist = _deque((v, anchor_bound) for v in seed_vars)
        slice_truncated = False
        while worklist:
            if len(slice_chain) >= 100:
                slice_truncated = True
                break
            v, before = worklist.popleft()
            if not v or (v, before) in visited_vars:
                continue
            visited_vars.add((v, before))
            reaching = [d for d in defs.get(v, []) if d["op_index"] < before]
            # Loop-carried/phi defs may list after the use; fall back to the
            # earliest def and mark it, rather than dropping the lineage.
            d = reaching[-1] if reaching else (defs[v][0] if defs.get(v) else None)
            after_anchor = bool(d) and not reaching
            if d:
                slice_chain.append({
                    "var": d.get("output") or v,
                    "var_key": v,
                    "output": d.get("output") or v,
                    "op_index": d.get("op_index"),
                    "opcode": d.get("opcode"),
                    "inputs": d.get("inputs", []),
                    "address": d.get("address"),
                    "definition_after_anchor": after_anchor,
                })
                for iv in (d.get("input_keys") or d.get("inputs", [])):
                    if iv:
                        worklist.append((iv, d["op_index"]))

        # Forward slice: ops transitively using the seed vars (was claimed
        # in the docstring but never returned).
        forward_slice: List[Dict[str, Any]] = []
        fwd_seen_ops: Set[int] = set()
        fwd_vars = set(seed_vars)
        changed = True
        while changed and len(forward_slice) < 100:
            changed = False
            for rec in op_records:
                if rec["op_index"] in fwd_seen_ops:
                    continue
                if fwd_vars & set(rec.get("input_keys", [])):
                    fwd_seen_ops.add(rec["op_index"])
                    forward_slice.append({
                        "op_index": rec["op_index"], "opcode": rec["opcode"],
                        "address": rec["address"], "inputs": rec["inputs"],
                        "output": rec["output"],
                    })
                    if rec.get("output_key"):
                        fwd_vars.add(rec["output_key"])
                    changed = True
                    if len(forward_slice) >= 100:
                        break
        forward_truncated = len(forward_slice) >= 100 and any(
            rec["op_index"] not in fwd_seen_ops and (fwd_vars & set(rec.get("input_keys", [])))
            for rec in op_records
        )

        sources_out = sources[:25]
        sinks_out = sinks[:25]
        return {
            "status": "not_found" if target_var and not target_var_found else "ok",
            "target_var_found": target_var_found,
            "seed_definition_ambiguous": seed_ambiguous,
            "backward_slice_truncated": slice_truncated,
            "forward_slice": forward_slice,
            "forward_slice_truncated": forward_truncated,
            "sources_truncated": len(sources) > 25,
            "sinks_truncated": len(sinks) > 25,
            "function": fn_name,
            "entry_point": func_data.get("entry_point") or func_data.get("address"),
            "total_pcode_ops": len(ops),
            "tracked_seed_vars": seed_vars,
            "sliced_from_address": sliced_from_addr,
            "sliced_from_op_index": sliced_from_op_idx,
            "slice_anchor_matched": slice_anchor_matched,
            "sources_count": len(sources),
            "sinks_count": len(sinks),
            "sources": sources_out,
            "sinks": sinks_out,
            "sources_sample": sources_out,
            "sinks_sample": sinks_out,
            "backward_slice": slice_chain,
            "decompiler_summary": self.correlate_decompiler_ast(func_data),
            "epistemic_classification": "HIGH_PCODE_SSA_DEF_USE_SLICE",
        }

    @staticmethod
    def correlate_decompiler_ast(func_data: Dict[str, Any]) -> Dict[str, Any]:
        """Structures any Decompiler C pseudocode, signature, and local variables from Ghidra."""
        c_code = func_data.get("decompiled_c", "")
        sig = func_data.get("signature", "")
        locals_list = func_data.get("local_variables", [])
        return {
            "has_decompiled_c": bool(c_code),
            "signature": sig or None,
            "local_variables_count": len(locals_list) if isinstance(locals_list, list) else 0,
            "local_variables": locals_list[:50] if isinstance(locals_list, list) else [],
            "decompiled_c_preview": c_code[:4000] if isinstance(c_code, str) and c_code else None,
        }
