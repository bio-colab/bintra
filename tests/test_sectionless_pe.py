import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from binary_neural_engine import BinaryFormatInspector as Inspector
from bintra_reporting.contract import report


class SectionlessPE(unittest.TestCase):
    def parse(self, *, alignment=8, file_alignment=8, headers=160, image=512,
              entry=191, sections=0, magic=0x10B, length=256):
        data = bytearray(256)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 60, 64)
        struct.pack_into("<4sHH12xHH", data, 64, b"PE\0\0", 332, sections, 72, 2)
        struct.pack_into("<H", data, 88, magic)
        struct.pack_into("<I", data, 104, entry)
        struct.pack_into("<II", data, 120, alignment, file_alignment)
        struct.pack_into("<II", data, 144, image, headers)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.bin"
            path.write_bytes(data[:length])
            return Inspector.inspect(str(path))

    def test_file_backed_range(self):
        report = self.parse()
        self.assertEqual(report["entry_point_file_offset"], "0xbf")
        for value in (-1, 0, 191, 255, 256, 511):
            expected = value if 0 <= value < 256 else None
            self.assertEqual(Inspector.rva_to_offset(report, value), expected)
            self.assertEqual(Inspector.offset_to_rva(report, value), expected)

    def test_no_entry_or_unbacked_entry(self):
        for entry in (0, 256, 400):
            self.assertIsNone(self.parse(entry=entry)["entry_point_file_offset"])

    def test_no_speculative_fallback(self):
        for params in (dict(alignment=4), dict(alignment=0, file_alignment=0),
                       dict(alignment=5, file_alignment=5), dict(headers=152),
                       dict(headers=264), dict(image=200), dict(sections=1),
                       dict(magic=0x20B), dict(length=159)):
            with self.subTest(params=params):
                report = self.parse(**params)
                self.assertNotIn("flat_file_span", report)
                self.assertIsNone(report["entry_point_file_offset"])

    def test_scope(self):
        tool = "bintra_inspect_binary"
        full = report(tool, self.parse())
        self.assertEqual(full["coverage"], "partial")
        self.assertIn({"code": "pe_no_sections"}, full["issues"])
        self.assertIn("address_mapping_inferred", full["limits"])
        names = report(tool, {"scope": "STATIC_PE_IMPORT_NAMES", "import_names": []})
        self.assertEqual(names["limits"], ["runtime_dependencies_unverified"])
        self.assertNotIn("limits", report(tool, {"file_size": 64}))
