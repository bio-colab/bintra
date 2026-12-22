# -*- coding: utf-8 -*-
"""Deep ELF inspection: sections, segments, mitigations, degradation."""
import os
import struct
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

BENCH = os.path.expanduser("~/workspace/projects/bintra/bench")
TARGET = os.path.join(BENCH, "target")
STRIPPED = os.path.join(BENCH, "target_stripped")


def inspect(path):
    from binary_neural_engine import BinaryFormatInspector
    return BinaryFormatInspector.inspect(path)


class TestElfInspectDeep(unittest.TestCase):
    def assert_deep_shape(self, r):
        self.assertEqual(r["format"], "ELF")
        self.assertIn("is_64_bit", r)
        self.assertIn("machine", r)
        self.assertIn("sha256", r)
        names = [s["name"] for s in r["sections"]]
        self.assertIn(".text", names)
        text = r["sections"][names.index(".text")]
        self.assertTrue(text["is_executable"])
        self.assertGreater(text["size"], 0)
        self.assertGreaterEqual(text["shannon_entropy"], 0.0)
        seg_types = [s["type"] for s in r["segments"]]
        self.assertIn("LOAD", seg_types)
        self.assertIn("DYNAMIC", seg_types)
        mit = r["elf_security_mitigations"]
        for key in ("pie", "nx_stack", "relro_partial", "relro_full",
                    "stack_canary", "fortify_hint"):
            self.assertIn(key, mit)
            self.assertIsInstance(mit[key], bool)
        self.assertIn(r["relro_level"], ("none", "partial", "full"))
        self.assertTrue(any("libc" in n for n in r["needed_libraries"]))
        self.assertIsInstance(r["parse_warnings"], list)

    @unittest.skipUnless(os.path.exists("/bin/true"), "no /bin/true")
    def test_bin_true_deep(self):
        self.assert_deep_shape(inspect("/bin/true"))

    @unittest.skipUnless(os.path.exists(TARGET), "bench target absent")
    def test_bench_target_ground_truth(self):
        r = inspect(TARGET)
        self.assert_deep_shape(r)
        self.assertEqual(r["elf_type"], "DYN")
        self.assertTrue(r["elf_security_mitigations"]["pie"])
        self.assertTrue(r["elf_security_mitigations"]["nx_stack"])
        self.assertEqual(r["relro_level"], "full")
        self.assertIn("ld-linux", r["interpreter"])
        self.assertFalse(r["is_stripped"])
        self.assertGreater(r["symtab_count"], 0)
        self.assertTrue(r["build_id"])

    @unittest.skipUnless(os.path.exists(TARGET) and os.path.exists(STRIPPED),
                         "bench targets absent")
    def test_stripped_detection_differs(self):
        self.assertFalse(inspect(TARGET)["is_stripped"])
        self.assertTrue(inspect(STRIPPED)["is_stripped"])

    def _temp(self, data):
        fd, path = tempfile.mkstemp(prefix="bintra-elf-")
        os.write(fd, data)
        os.close(fd)
        self.addCleanup(os.remove, path)
        return path

    def test_truncated_elf_errors_explicitly(self):
        # Magic/ident without a header is corrupt, not ELF: mirrors
        # CORRUPT_PE for an MZ-only file (fuzz round 2026-12-22 found
        # magic-only classified ELF with triage stage ok).
        r = inspect(self._temp(b"\x7fELF\x02\x01\x01\x00"))
        self.assertEqual(r["format"], "CORRUPT_ELF")
        self.assertIn("error", r)

    def test_magic_only_is_corrupt_not_elf(self):
        r = inspect(self._temp(b"\x7fELF"))
        self.assertEqual(r["format"], "CORRUPT_ELF")
        self.assertIn("error", r)

    def test_invalid_class_errors_explicitly(self):
        r = inspect(self._temp(b"\x7fELF\x09\x01\x01\x00" + b"\x00" * 64))
        self.assertEqual(r["format"], "CORRUPT_ELF")
        self.assertIn("error", r)

    def test_synthetic_big_endian_32bit_header(self):
        ident = b"\x7fELF" + bytes([1, 2, 1, 0]) + b"\x00" * 8
        hdr = struct.pack(">HHIIIIIHHHHHH", 2, 40, 1, 0x8000, 0, 0,
                          0, 52, 32, 0, 40, 0, 0)
        r = inspect(self._temp(ident + hdr))
        self.assertEqual(r["format"], "ELF")
        self.assertFalse(r["is_64_bit"])
        self.assertEqual(r["endianness"], "big")
        self.assertEqual(r["machine"], "ARM")
        self.assertEqual(r["elf_type"], "EXEC")
        self.assertEqual(r["entry_point"], "0x8000")
        self.assertTrue(r["parse_warnings"])  # no phdr/shdr declared


if __name__ == "__main__":
    unittest.main()
