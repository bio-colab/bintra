import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from binary_neural_engine import BinaryFormatInspector as Inspector


class EditorEvidenceTests(unittest.TestCase):
    def classify(self, raw, normal=None, delayed=None, extra=0):
        return Inspector._text_editor_evidence(
            {"imports": {"modules": normal or {}}, "delay_imports": {"modules": delayed or {}}},
            raw, len(raw) + extra)

    io = {"KERNEL32.dll": ["ReadFile", "WriteFile"]}

    def test_rich_edit_without_text_format(self):
        evidence = self.classify(b"RichEdit50W\0", self.io)
        self.assertEqual(evidence["state"], "unknown")
        self.assertIn("rich_edit", evidence["signals"])

    def test_delayed_dialogs(self):
        evidence = self.classify(b"*.txt", self.io, {"COMDLG32.dll": ["FindTextW", "ReplaceTextA"]})
        self.assertEqual(evidence["state"], "candidate")
        self.assertEqual(evidence["signals"]["replace_dialog"]["source"], "delay_imports")
        self.assertEqual(evidence["runtime_behavior"], "unverified")

    def test_unicode_offsets_and_limits(self):
        raw = b"\0\0" + "RichEdit20W\0.RTF\0".encode("utf-16le")
        evidence = self.classify(raw, self.io, extra=100)
        self.assertEqual(evidence["state"], "candidate")
        self.assertEqual(evidence["signals"]["rich_edit"]["offset"], 2)
        self.assertTrue(evidence["literal_scan_truncated"])

    def test_no_guess_from_names_or_missing_imports(self):
        raw = b"notepad.exe TinyRetroPad ReadFile WriteFile RichEdit50W\0*.txt"
        for imports in ({}, {"kernel32.dll": ["ReadFile"]}, {"custom.dll": ["ReadFile", "WriteFile"]}):
            self.assertEqual(self.classify(raw, imports)["state"], "unknown")
        self.assertEqual(self.classify(b"")["signals"], {})
