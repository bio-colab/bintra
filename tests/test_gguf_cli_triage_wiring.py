# -*- coding: utf-8 -*-
"""GGUF deep validation wired into CLI scan-hybrid + triage (2026-12-19).

Before: deep validation (src/gguf_deep_validation.py) ran only in the
MCP scan_hybrid handler; CLI `scan-hybrid` and triage
`embedded_ai_scan` used the header-only engine scan, which accepted
defective containers as HIGH (proven live on truncated_tensor_data and
duplicate_tensor_name: CLI HIGH/is_hybrid=True, triage summary
"Embedded neural inference assets detected"). The unsupported-version
fixture emitted no finding at all, so its defect code was declared
nowhere outside validate_gguf itself.

After: apply_gguf_deep_validation runs inside the shared engine scan
(CLI, triage, MCP, sensory count), defective GGUF is downgraded to LOW
with defect codes declared in the finding, the triage stage, the
triage summary (survives --summary-only) and the Markdown report;
valid GGUF keeps its HIGH verdict; unverified IQ/TQ tensor types keep
their warnings declared instead of a full-consistency claim.

Corpus: the same 30 fixtures (7 valid, 23 defective, ground truth by
construction) as tests/test_weakness_roadmap_mcp_gguf.py, loaded from
that file so there is one corpus definition.
"""
import contextlib
import importlib.util
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

_spec = importlib.util.spec_from_file_location(
    "gguf_corpus",
    os.path.join(os.path.dirname(__file__),
                 "test_weakness_roadmap_mcp_gguf.py"))
_corpus = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_corpus)
_fixtures = _corpus._fixtures


def _write(td, blob, name="x.bin"):
    path = os.path.join(td, name)
    with open(path, "wb") as fh:
        fh.write(blob)
    return path


def _gguf_findings(scan):
    return [f for f in scan.get("findings", [])
            if str(f.get("identifier", "")).startswith("GGUF")]


def _cli_scan_hybrid(path):
    """CLI scan-hybrid path (argparse + print_report), in-process."""
    from bintra_cli.commands.binary import run_binary_engine
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        run_binary_engine(["bintra", "scan-hybrid", "--file", path])
    return json.loads(buf.getvalue())


def _triage(path):
    from analysis_orchestrator import BinaryTriageOrchestrator
    return BinaryTriageOrchestrator.triage_binary(
        path, include_deobfuscation=False, include_sensory=False)


def _score(rows):
    """rows: (expected_valid, predicted_high). Returns counts+precision."""
    tp = sum(1 for v, h in rows if v and h)
    fp = sum(1 for v, h in rows if not v and h)
    fn = sum(1 for v, h in rows if v and not h)
    tn = sum(1 for v, h in rows if not v and not h)
    return tp, fp, fn, tn, (tp / (tp + fp) if tp + fp else 1.0)


class TestGgufCliScanHybridCorpus(unittest.TestCase):
    def test_corpus_through_cli_scan_hybrid(self):
        rows = []
        for name, (blob, valid, code) in _fixtures().items():
            with tempfile.TemporaryDirectory() as td:
                data = _cli_scan_hybrid(_write(td, blob))
            gg = _gguf_findings(data)
            self.assertTrue(gg, name)
            for finding in gg:
                self.assertIn("gguf_deep_validation", finding, name)
            high = any(f["confidence"] == "HIGH" for f in gg)
            rows.append((valid, high))
            self.assertEqual(high, valid, name)
            self.assertEqual(data["is_hybrid_binary"], valid, name)
            if valid:
                self.assertTrue(all(
                    f["gguf_deep_validation"]["valid"] for f in gg), name)
            else:
                codes = [d["code"] for f in gg
                         for d in f["gguf_deep_validation"]["defects"]]
                self.assertIn(code, codes, name)
                self.assertTrue(all(f["confidence"] == "LOW" for f in gg),
                                name)
                self.assertIn(code, gg[0]["details"], name)
        tp, fp, fn, tn, precision = _score(rows)
        self.assertEqual((tp, fp, fn, tn), (7, 0, 0, 23))
        self.assertEqual(precision, 1.0)
        self.assertEqual(tn, 23)  # defect detection 23/23 via CLI

    def test_cli_subprocess_valid_and_defective(self):
        cli_py = os.path.join(SRC_DIR, "cli.py")
        for name, expect_high in (("valid_v3", True),
                                  ("bad_version_99", False)):
            blob, valid, code = _fixtures()[name]
            with tempfile.TemporaryDirectory() as td:
                path = _write(td, blob)
                proc = subprocess.run(
                    [sys.executable, cli_py, "scan-hybrid",
                     "--file", path],
                    capture_output=True, text=True, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            gg = _gguf_findings(data)
            self.assertTrue(gg, name)
            self.assertEqual(
                any(f["confidence"] == "HIGH" for f in gg), expect_high)
            if code:
                codes = [d["code"] for f in gg
                         for d in f["gguf_deep_validation"]["defects"]]
                self.assertIn(code, codes)


class TestGgufTriageCorpus(unittest.TestCase):
    def test_corpus_through_triage(self):
        rows = []
        for name, (blob, valid, code) in _fixtures().items():
            with tempfile.TemporaryDirectory() as td:
                res = _triage(_write(td, blob))
            scan = res["artifacts"]["embedded_ai_scan"]
            gg = _gguf_findings(scan)
            self.assertTrue(gg, name)
            for finding in gg:
                self.assertIn("gguf_deep_validation", finding, name)
            high = any(f["confidence"] == "HIGH" for f in gg)
            rows.append((valid, high))
            self.assertEqual(high, valid, name)
            self.assertEqual(scan["is_hybrid_binary"], valid, name)
            stage = res["stage_statuses"]["embedded_ai_scan"]
            self.assertEqual(stage["is_hybrid_binary"], valid, name)
            facts = " ".join(res["summary"].get("observed_facts", []))
            if valid:
                self.assertEqual(stage["gguf_defect_codes"], [], name)
                self.assertEqual(stage["gguf_defective_count"], 0, name)
                self.assertIn("Embedded neural inference assets detected",
                              facts, name)
                self.assertNotIn(
                    "GGUF_DEEP_VALIDATION_FAILED",
                    res["summary"].get("heuristic_indicators", []), name)
            else:
                self.assertIn(code, stage["gguf_defect_codes"], name)
                self.assertGreaterEqual(stage["gguf_defective_count"], 1,
                                        name)
                self.assertIn(code, facts, name)
                self.assertIn(
                    "GGUF_DEEP_VALIDATION_FAILED",
                    res["summary"].get("heuristic_indicators", []), name)
                self.assertNotIn(
                    "Embedded neural inference assets detected", facts, name)
        tp, fp, fn, tn, precision = _score(rows)
        self.assertEqual((tp, fp, fn, tn), (7, 0, 0, 23))
        self.assertEqual(precision, 1.0)
        self.assertEqual(tn, 23)  # defect detection 23/23 via triage

    def test_defective_codes_survive_summary_and_markdown(self):
        from analysis_orchestrator import (
            BinaryTriageOrchestrator, summarize_triage)
        blob, _, code = _fixtures()["overlapping_tensors"]
        with tempfile.TemporaryDirectory() as td:
            res = _triage(_write(td, blob))
        summarized = summarize_triage(res)
        facts = " ".join(summarized["summary"].get("observed_facts", []))
        self.assertIn(code, facts)
        md = BinaryTriageOrchestrator.generate_markdown_report(res)
        self.assertIn(code, md)
        self.assertIn("`LOW`", md)

    def test_valid_gguf_verdict_unchanged(self):
        blob, _, _ = _fixtures()["valid_v3"]
        with tempfile.TemporaryDirectory() as td:
            path = _write(td, blob)
            cli = _cli_scan_hybrid(path)
            res = _triage(path)
        for scan in (cli, res["artifacts"]["embedded_ai_scan"]):
            gg = _gguf_findings(scan)
            self.assertEqual(len(gg), 1)
            self.assertEqual(gg[0]["confidence"], "HIGH")
            self.assertIn("deep-validated", gg[0]["details"])
            self.assertTrue(gg[0]["gguf_deep_validation"]["valid"])
            self.assertTrue(scan["is_hybrid_binary"])


class TestGgufWarningsAndNoise(unittest.TestCase):
    def test_iq_tq_unverified_types_warn_not_defect(self):
        # ggml type ids 20 (IQ4_NL) and 31 (TQ1_0) are plausible but
        # outside GGML_TYPE_TRAITS: warnings preserved, verdict HIGH,
        # no full-consistency claim.
        blob = _corpus._build(
            _corpus._VALID_KVS,
            [_corpus._tensor("iq.weight", [32], 20, 0),
             _corpus._tensor("tq.weight", [32], 31, 32)],
            bytes(64))
        with tempfile.TemporaryDirectory() as td:
            path = _write(td, blob)
            cli = _cli_scan_hybrid(path)
            res = _triage(path)
        for scan in (cli, res["artifacts"]["embedded_ai_scan"]):
            gg = _gguf_findings(scan)
            self.assertEqual(len(gg), 1)
            self.assertEqual(gg[0]["confidence"], "HIGH")
            deep = gg[0]["gguf_deep_validation"]
            self.assertTrue(deep["valid"])
            self.assertEqual(deep["defects"], [])
            self.assertEqual(len(deep["warnings"]), 2)
            self.assertTrue(all("unverified" in w
                                for w in deep["warnings"]))
            self.assertIn("warnings", gg[0]["details"])
            self.assertNotIn("all consistent", gg[0]["details"])
            self.assertTrue(scan["is_hybrid_binary"])
        facts = " ".join(res["summary"].get("observed_facts", []))
        self.assertIn("declared warnings", facts)
        self.assertIn("unverified", facts)

    def test_bare_gguf_magic_noise_stays_silent(self):
        # Unsupported version + implausible counts = bare-magic noise:
        # no finding (the plausible-header candidate must not turn
        # every "GGUF" string in a binary into a report entry).
        blob = b"docs GGUF" + struct.pack("<IQQ", 99, 10 ** 12, 10 ** 12)
        with tempfile.TemporaryDirectory() as td:
            data = _cli_scan_hybrid(_write(td, blob))
        self.assertEqual(_gguf_findings(data), [])
        self.assertFalse(data["is_hybrid_binary"])


if __name__ == "__main__":
    unittest.main()
