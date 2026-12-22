# -*- coding: utf-8 -*-
"""Cycle 4 area A ground-truth guards: Ghidra analyze/call-graph/data-flow/
similar, evidence graph + fuse, wsp audit. Synthetic exports with known
topology/slices/weights; no Ghidra runs."""
import json
import os
import struct
import sys
import tempfile
import unittest

import numpy as np

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from ghidra_export_store import GhidraExportStore, is_sensitive_api
from ghidra_pcode_vectorizer import GhidraAnnotationPlanner, GhidraDeepAnalyzer, PcodeFunctionMatcher
from windows_intelligence.evidence_engine.graph_model import (
    EvidenceGraph, evaluate_data_flow_crash_causality, fuse_static_dynamic_ghidra,
)
from bintra_engine import (
    AmenabilityDiagnostic, CrossLayerCircuitAnalyzer, WeightSecurityAuditor, wsp_audit_model,
)

A = GhidraDeepAnalyzer()


def export():
    return {"program_name": "t", "functions": [
        {"name": "helper", "entry_point": "0x2000", "callees": ["VirtualAlloc"],
         "pcode_ops": [{"opcode": "CALL", "target_name": "VirtualAlloc", "address": "0x2010"}], "xrefs": []},
        {"name": "main", "entry_point": "0x1000", "callees": ["0x002000", "disconnect_handler"],
         "pcode_ops": [], "xrefs": [{"from": "0x1005", "to": "0x2000", "type": "CALL", "symbol": "helper"}]},
        {"name": "disconnect_handler", "entry_point": "0x3000", "callees": [], "pcode_ops": []},
        {"name": "dup", "entry_point": "0x4000", "callees": ["a"], "pcode_ops": []},
        {"name": "dup", "entry_point": "0x5000", "callees": ["b", "b"], "pcode_ops": []},
    ]}


class TestSensitiveApi(unittest.TestCase):
    def test_substring_false_positives(self):
        for n in ("disconnect_handler", "reconnect", "my_memcpy_helper", "VirtualAllocHelper", "connect_ex"):
            self.assertFalse(is_sensitive_api(n), n)

    def test_real_forms(self):
        for n in ("VirtualAlloc", "VirtualAllocExW", "kernel32.dll::CreateFileW",
                  "_VirtualAlloc@8", "j_VirtualProtect", "connect", "memcpy", "LoadLibraryA"):
            self.assertTrue(is_sensitive_api(n), n)


class TestCallGraph(unittest.TestCase):
    def test_address_callee_resolved_and_bfs_reaches_api(self):
        cg = A.build_call_graph_and_xrefs(export(), target_function="main")
        self.assertEqual(cg["callees_map"]["main"], ["helper", "disconnect_handler"])
        self.assertIn("VirtualAlloc", cg["target_subgraph"]["reachable_nodes"])
        self.assertTrue(cg["target_subgraph"]["target_found"])

    def test_upstream_order_independent_and_no_disconnect_api(self):
        cg = A.build_call_graph_and_xrefs(export())
        self.assertEqual([r["api"] for r in cg["sensitive_api_reachability"]], ["VirtualAlloc"])
        self.assertEqual(cg["sensitive_api_reachability"][0]["upstream_callers"], ["main"])

    def test_duplicate_names_merge_dedup(self):
        cg = A.build_call_graph_and_xrefs(export())
        self.assertEqual(cg["callees_map"]["dup"], ["a", "b"])
        self.assertEqual(cg["duplicate_function_names"], 1)
        self.assertEqual(cg["call_edges_count"], 5)

    def test_missing_target_and_negative_depth(self):
        cg = A.build_call_graph_and_xrefs(export(), target_function="nope", max_depth=-1)
        self.assertFalse(cg["target_subgraph"]["target_found"])
        self.assertEqual(cg["target_subgraph"]["reachable_nodes"], [])
        self.assertEqual(cg["target_subgraph"]["max_depth"], 0)

    def test_malformed_fields_no_crash_no_char_edges(self):
        cg = A.build_call_graph_and_xrefs({"functions": [
            "x", {"name": "f", "entry_point": "0x1", "callees": "VirtualAlloc", "pcode_ops": ["CALL"]}]})
        self.assertEqual(cg["call_edges_count"], 0)
        self.assertEqual(cg["functions_indexed"], 1)

    def test_target_by_address(self):
        cg = A.build_call_graph_and_xrefs(export(), target_function="0x1000")
        self.assertEqual(cg["target_subgraph"]["root"], "main")


class TestDataFlow(unittest.TestCase):
    FN = {"name": "f", "entry_point": "0x1000", "pcode_ops": [
        {"opcode": "COPY", "output": "RAX", "inputs": ["1"], "address": "0x1000"},
        {"opcode": "STORE", "inputs": ["RAX"], "address": "0x1004"},
        {"opcode": "COPY", "output": "RAX", "inputs": ["2"], "address": "0x1008"},
        {"opcode": "RETURN", "inputs": ["RAX"], "address": "0x100c"}]}

    def test_reaching_definition_at_anchor(self):
        # STORE at 0x1004 reads the first RAX def, not the later redefinition.
        r = A.slice_data_flow(self.FN, target_address="0x1004")
        self.assertEqual([e["op_index"] for e in r["backward_slice"]], [0])
        r2 = A.slice_data_flow(self.FN, target_address="0x100c")
        self.assertEqual([e["op_index"] for e in r2["backward_slice"]], [2])

    def test_missing_var_not_fabricated_anchor(self):
        r = A.slice_data_flow(self.FN, target_var="NOPE_VAR")
        self.assertEqual(r["status"], "not_found")
        self.assertFalse(r["slice_anchor_matched"])
        self.assertFalse(r["target_var_found"])

    def test_malformed_ops_and_string_inputs(self):
        r = A.slice_data_flow({"name": "f", "pcode_ops": [
            "COPY", {"opcode": "STORE", "inputs": "RAX", "address": "0x1"}]})
        self.assertEqual(r["sinks"][0]["inputs"], ["RAX"])

    def test_truncation_declared_and_forward_slice(self):
        ops = [{"opcode": "COPY", "output": f"v{i}", "inputs": [f"v{i+1}"],
                "address": hex(0x1000 + i)} for i in range(150)]
        r = A.slice_data_flow({"name": "f", "pcode_ops": ops}, target_var="v0")
        self.assertEqual(len(r["backward_slice"]), 100)
        self.assertTrue(r["backward_slice_truncated"])
        r2 = A.slice_data_flow(self.FN, target_var="RAX")
        self.assertTrue(r2["seed_definition_ambiguous"])
        self.assertIn(1, [e["op_index"] for e in r2["forward_slice"]])


class TestSimilarAnalyzeProfile(unittest.TestCase):
    @staticmethod
    def mk(op, n):
        return [{"opcode": op, "inputs": ["x"], "output": "y"} for _ in range(n)]

    def test_limit_truncation_declared(self):
        exp = {"functions": [{"name": f"c{i}", "entry_point": hex(0x1000 + i),
                              "pcode_ops": self.mk("INT_ADD", 10)} for i in range(5)]}
        r = GhidraExportStore.from_path(exp).search_similar_functions(
            reference_function="c0", threshold=0.5, limit=2)
        self.assertEqual(r["total_matches_above_threshold"], 5)
        self.assertTrue(r["truncated_by_limit"])

    def test_unknown_opcode_reference_and_match(self):
        exp = {"functions": [{"name": "c", "entry_point": "0x1", "pcode_ops": self.mk("INT_ADD", 10)}]}
        r = GhidraExportStore.from_path(exp).search_similar_functions(
            reference_pcode=self.mk("ZZZ_UNKNOWN", 5), threshold=0.0)
        self.assertEqual(r["status"], "reference_without_known_pcode")
        m = PcodeFunctionMatcher.match(self.mk("ZZZ_UNKNOWN", 10), self.mk("ZZZ_UNKNOWN", 10))
        self.assertFalse(m["is_semantic_match"])
        self.assertEqual(m["confidence"], "INSUFFICIENT_EVIDENCE")

    def test_nan_threshold_and_negative_limit_rejected(self):
        exp = {"functions": [{"name": "c", "entry_point": "0x1", "pcode_ops": self.mk("INT_ADD", 10)}]}
        st = GhidraExportStore.from_path(exp)
        with self.assertRaises(ValueError):
            st.search_similar_functions(reference_function="c", threshold=float("nan"))
        with self.assertRaises(ValueError):
            st.search_similar_functions(reference_function="c", limit=-1)

    def test_tiny_and_scale_evidence_flags(self):
        exp = {"functions": [
            {"name": "ref", "entry_point": "0x1", "pcode_ops": self.mk("INT_ADD", 1)},
            {"name": "big", "entry_point": "0x2", "pcode_ops": self.mk("INT_ADD", 100)}]}
        r = GhidraExportStore.from_path(exp).search_similar_functions(
            reference_function="ref", threshold=0.0)
        self.assertTrue(all(m["insufficient_evidence"] for m in r["matches"]))

    def test_profile_empty_and_unknown_opcode(self):
        p = GhidraExportStore.from_path({"functions": []}).query_computational_profile()
        self.assertEqual(p["architectural_classification"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(p["confidence_score"], 0.0)
        p2 = GhidraExportStore.from_path({"functions": [
            {"name": "f", "callees": ["disconnect_handler"],
             "pcode_ops": [{"opcode": "ZZZ"}, {"opcode": "INT_ADD"}]}]}).query_computational_profile()
        self.assertEqual(p2["unknown_opcode_count"], 1)
        self.assertEqual(p2["category_distribution"]["SUBPIECE_CAST"], 0)
        self.assertEqual(p2["sensitive_api_functions_count"], 0)

    def test_analyze_skipped_counted(self):
        r = GhidraAnnotationPlanner.analyze_program_export(export())
        self.assertEqual(r["total_functions"], 5)
        self.assertEqual(r["analyzed_functions"] + r["skipped_without_pcode"], 5)

    def test_inspect_callers_by_address_and_no_fake_cyclomatic(self):
        st = GhidraExportStore.from_path(export())
        ins = st.inspect_function("helper")
        self.assertEqual(ins["callers"], ["main"])
        self.assertIsNone(ins["cyclomatic_complexity"])


class TestSqliteParity(unittest.TestCase):
    def test_xrefs_count_like_escape_and_dup_entry(self):
        funcs = [
            {"name": "main", "entry_point": "0x1000", "size": 10, "callees": ["0x2000"],
             "pcode_ops": [], "xrefs": [{"from": hex(0x1000 + i), "to": "0x2000",
                                         "type": "CALL", "symbol": "helper"} for i in range(600)]},
            {"name": "helper", "entry_point": "0x2000", "size": 10,
             "callees": ["VirtualAlloc"], "pcode_ops": [], "xrefs": []},
            {"name": "pct%fn", "entry_point": "0x3000", "size": 5, "callees": [], "pcode_ops": [], "xrefs": []},
            {"name": "dupentry", "entry_point": "0x2000", "size": 5, "callees": ["y"], "pcode_ops": [], "xrefs": []},
        ]
        with tempfile.TemporaryDirectory() as td:
            # Ingest writes are workspace-confined; use the bintra workspace.
            from security.config import default_workspace_dir
            ws = default_workspace_dir()
            os.makedirs(ws, exist_ok=True)
            src = os.path.join(ws, "c4_test_exp.json")
            db = os.path.join(ws, "c4_test_exp.db")
            with open(src, "w") as f:
                json.dump({"program_name": "t", "functions": funcs}, f)
            GhidraExportStore.ingest_to_sqlite(src, db, overwrite=True)
            st = GhidraExportStore.from_path(db)
            self.assertEqual(st.count_functions(), 3)  # duplicate entry skipped whole
            cg = st.build_call_graph_and_xrefs(target_function="main")
            self.assertEqual(cg["xrefs_count"], 600)
            self.assertTrue(cg["xrefs_truncated"])
            self.assertIn("VirtualAlloc", cg["target_subgraph"]["reachable_nodes"])
            self.assertEqual(cg["sensitive_api_reachability"][0]["upstream_callers"], ["main"])
            self.assertEqual(cg["sensitive_api_reachability"][0]["caller_address"], "0x2000")
            self.assertEqual(st.search_functions(query="%")["total_matches"], 1)
            self.assertEqual(st.inspect_function("helper")["callers"], ["main"])
            st.close()


class TestEvidence(unittest.TestCase):
    def test_mermaid_sanitized_and_node_merge(self):
        g = EvidenceGraph()
        g.add_node("a-b", "T", 'x\ny"] evil', keep=1)
        g.add_node("a-b", "T", "second")
        g.add_node("", "T", "empty")
        g.add_edge("a-b", "", "REL")
        m = g.to_mermaid()
        self.assertNotIn("\ny", m)
        self.assertIn("node[", m)
        self.assertEqual(g.nodes["a-b"].properties["keep"], 1)

    def test_causality_register_only_and_module_substring_not_correlated(self):
        df = {"function": "a", "entry_point": "0x5000",
              "sinks": [{"address": "0x9000", "inputs": ["RAX"]}], "backward_slice": [], "sources": []}
        crash = {"fault_rva": "0x1000", "culprit_register": "RAX", "fault_module": "app.exe"}
        self.assertEqual(evaluate_data_flow_crash_causality(df, crash)["level"], "CO_OCCURRENCE")

    def test_causality_fault_before_entry_not_correlated(self):
        df = {"function": "zzz", "entry_point": "0x5000", "sinks": [], "backward_slice": [], "sources": []}
        r = evaluate_data_flow_crash_causality(df, {"fault_rva": "0x4000", "culprit_register": "RBX"})
        self.assertEqual(r["level"], "CO_OCCURRENCE")

    def test_causality_fault_rva_zero_not_substituted(self):
        df = {"function": "f", "sinks": [{"address": "0x140001000", "inputs": ["RAX"]}],
              "backward_slice": [{"address": "0x140001000", "output": "RAX", "inputs": ["RAX"]}],
              "sources": [], "sliced_from_address": "0x140001000"}
        crash = {"fault_rva": 0, "fault_address": "0x140001000", "culprit_register": "RAX"}
        r = evaluate_data_flow_crash_causality(df, crash, provenance={"status": "VERIFIED_CRYPTOGRAPHIC_HASH"})
        self.assertNotEqual(r["level"], "CAUSALLY_VALIDATED")

    def test_causality_none_inputs(self):
        self.assertEqual(evaluate_data_flow_crash_causality(None, None)["level"], "CO_OCCURRENCE")

    def test_fuse_empty_and_bad_types(self):
        self.assertEqual(fuse_static_dynamic_ghidra()["status"], "no_evidence")
        r = fuse_static_dynamic_ghidra(pe_forensics={"status": "ok", "sha256": 123,
                                                     "pdata_functions": "x"},
                                       ghidra_call_graph="nope", crash_rca=42)
        self.assertEqual(r["fused_graph"]["total_nodes"], 1)


def write_st(path, tensors):
    hdr, blobs, off = {}, [], 0
    for n, a in tensors.items():
        b = np.ascontiguousarray(a, dtype=np.float32).tobytes()
        hdr[n] = {"dtype": "F32", "shape": list(a.shape), "data_offsets": [off, off + len(b)]}
        blobs.append(b); off += len(b)
    hb = json.dumps(hdr).encode()
    hb += b" " * ((8 - len(hb) % 8) % 8)
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(hb)) + hb + b"".join(blobs))


class TestWsp(unittest.TestCase):
    def test_missing_tensor_and_empty_model_are_errors(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "m.safetensors")
            write_st(p, {"w": np.eye(4, dtype=np.float32), "bias": np.ones(4, dtype=np.float32)})
            with self.assertRaises(KeyError):
                wsp_audit_model(p, "MISSING")
            e = os.path.join(td, "e.safetensors")
            write_st(e, {})
            with self.assertRaises(ValueError):
                wsp_audit_model(e)

    def test_induction_partner_distinct_2d_or_declared_skip(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "m.safetensors")
            write_st(p, {"w": np.eye(4, dtype=np.float32), "bias": np.ones(4, dtype=np.float32)})
            r = wsp_audit_model(p, "w")
            self.assertIsNone(r["cross_layer_induction"])  # bias is not a layer matrix
            self.assertIn("no distinct 2-D", r["cross_layer_induction_skipped_reason"])
            r2 = wsp_audit_model(p, "bias")
            self.assertIsNone(r2["cross_layer_induction"])
            self.assertEqual(r2["effective_rank_analysis"]["inferred_domain_profile"],
                             "NOT_APPLICABLE_NON_MATRIX_TENSOR")
            write_st(p, {"a": np.eye(4, dtype=np.float32), "b": np.eye(4, dtype=np.float32)})
            r3 = wsp_audit_model(p, "b")  # partner must not be itself
            self.assertEqual(r3["cross_layer_partner_tensor"], "a")
            self.assertIsNotNone(r3["cross_layer_induction"])

    def test_nonfinite_and_zero_guards(self):
        nan = np.full((4, 4), np.nan, dtype=np.float32)
        self.assertEqual(CrossLayerCircuitAnalyzer.compute_effective_rank(nan)["nonfinite_count"], 16)
        self.assertFalse(AmenabilityDiagnostic.evaluate_surgical_amenability(nan)["is_amenable_to_weight_surgery"])
        self.assertFalse(AmenabilityDiagnostic.evaluate_surgical_amenability(
            np.zeros((4, 4), dtype=np.float32))["is_amenable_to_weight_surgery"])
        sec = WeightSecurityAuditor.audit_weights_without_evaluation(nan)
        self.assertFalse(sec["audit_valid"])
        json.dumps(sec)  # no NaN leaks into JSON
        self.assertEqual(CrossLayerCircuitAnalyzer.compute_effective_rank(
            np.array(3.0, dtype=np.float32))["effective_rank"], 0.0)

    def test_induction_truncation_and_zero_declared(self):
        r = CrossLayerCircuitAnalyzer.analyze_cross_layer_induction(
            np.eye(4, dtype=np.float32), np.eye(2, dtype=np.float32), num_heads=4)
        self.assertTrue(r["shape_truncated"])
        self.assertEqual(r["num_heads_requested"], 4)
        z = CrossLayerCircuitAnalyzer.analyze_cross_layer_induction(
            np.zeros((4, 4), dtype=np.float32), np.zeros((4, 4), dtype=np.float32), num_heads=4)
        self.assertEqual(z["inferred_corpus_type"], "INSUFFICIENT_EVIDENCE")


if __name__ == "__main__":
    unittest.main()
