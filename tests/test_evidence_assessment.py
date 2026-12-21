"""Regression tests for optional, claim-scoped assessments."""
import copy
import itertools
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from windows_intelligence.evidence_engine.assessment import (
    Observation, assess, fusion_assessment, hardware_assessment
)
from windows_intelligence.evidence_engine.graph_model import fuse_static_dynamic_ghidra
from windows_intelligence.system_introspection import native_evidence


class EvidenceAssessment(unittest.TestCase):
    def test_repeated_reports_are_not_independent(self):
        x = Observation("one", "image", 0)
        y = Observation("two", "image", 0)
        self.assertEqual(assess([x]), assess([x] * 10000))
        self.assertEqual(assess([x,y])["complete_origins"], 1)
        self.assertFalse(assess([x,y])["independent_corroboration"])
        self.assertTrue(assess([x, Observation("second", "other", 0)])["independent_corroboration"])

    def test_conflict_beats_majority_and_order(self):
        rows = [Observation("a", "first", 1), Observation("b", "second", 1),
                Observation("c", "third", True)]
        for sample in itertools.permutations(rows):
            result = assess(sample)
            self.assertEqual(result, assess(rows))
            self.assertEqual(result["basis"], "conflicting_observations")
            self.assertFalse(result["independent_corroboration"])

    def test_missing_and_partial(self):
        rows = [Observation("a", None, 1), Observation("b", "second", None),
                Observation("c", "third", 1, False)]
        self.assertEqual(assess(rows)["information_credibility"], 6)
        self.assertEqual(assess([])["complete_origins"], 0)

    def test_no_promotion_by_source_grade(self):
        pe = dict(sha256="b"*64, status="ok", source_reliability="A")
        base = fusion_assessment(pe)
        graded = fusion_assessment(pe, ratings={"pe": ("B", "case_review")})
        self.assertEqual(base["source_reliability"]["pe"]["grade"], "F")
        self.assertEqual(graded["source_reliability"]["pe"]["grade"], "B")
        self.assertEqual(graded["claims"], base["claims"])
        with self.assertRaises(ValueError):
            fusion_assessment(pe, ratings={"pe": ("A", "")})

    def test_same_file_full_digest_and_redaction(self):
        pe = dict(status="ok", sha256="a"*64)
        prov = dict(status="VERIFIED_CRYPTOGRAPHIC_HASH", verified=True, matched_sha256="A"*64)
        result = fusion_assessment(pe, pe, pe, provenance=prov)
        self.assertEqual(result["claims"]["target_digest"]["complete_origins"], 1)
        self.assertNotIn("a"*12, json.dumps(result))
        self.assertIn("export_integrity_unverified", result["gaps"])
        prov["matched_sha256"] = "a"*63+"b"
        conflict = fusion_assessment(pe, provenance=prov)
        self.assertEqual(conflict["claims"]["target_digest"]["basis"], "conflicting_observations")
        self.assertIn("target_identity_unresolved", conflict["gaps"])

    def test_quarantine_and_heuristic_are_not_sources(self):
        for state in ("PROVENANCE_HASH_MISMATCH","PROVENANCE_CONTENT_TAMPERED","HEURISTIC_NAME_MATCH"):
            result = fusion_assessment(provenance={"status":state,"matched_sha256":"a"*64})
            self.assertEqual(result["claims"]["target_digest"]["complete_origins"], 0)
            self.assertIn("export_target_unverified", result["gaps"])
            self.assertEqual("export_quarantined" in result["gaps"], state.startswith("PROVENANCE_"))

    def test_graph_unchanged(self):
        params = dict(pe_forensics=dict(status="ok", sha256="a"*64),
                      binary_inspection=dict(sha256="a"*64, format="PE"))
        base = fuse_static_dynamic_ghidra(**params)
        result = fuse_static_dynamic_ghidra(**params, assess_evidence=True)
        self.assertNotIn("assessment", base)
        result.pop("assessment")
        self.assertEqual(base, result)

    def test_no_count_inference_or_event_leak(self):
        data = dict(history=dict(sources={
            "usb":dict(status="success", parent_groups=[{"ref":"PRIVATE"}]*13),
            "registry":dict(status="success",instances=7),
            "wifi":dict(status="success",truncated=True,connected_names=9),
            "power":dict(status="success")},
            findings=[dict(kind="probable_unexpected_shutdown",source="power")]*2))
        before = copy.deepcopy(data)
        result = hardware_assessment(data)
        self.assertEqual(data, before)
        self.assertIn("physical_usb_count_unknown", result["gaps"])
        self.assertIn("shutdown_cause_unknown", result["gaps"])
        self.assertEqual(result["claims"]["unexpected_shutdown"]["complete_origins"], 1)
        self.assertEqual(result["claims"]["connected_network_names"]["information_credibility"], 6)
        self.assertNotIn("PRIVATE", json.dumps(result))

    @unittest.skipUnless(os.name == "nt", "Windows collector adapter")
    def test_no_extra_query(self):
        with patch.object(native_evidence, "_history") as history, patch.object(
                native_evidence, "_run", side_effect=AssertionError):
            raw = {"total_pnp_devices_enumerated": 10}
            self.assertEqual(native_evidence.enrich_hardware(raw.copy()), raw)
            self.assertIn("assessment", native_evidence.enrich_hardware(raw.copy(), assess_evidence=True))
            history.assert_not_called()
