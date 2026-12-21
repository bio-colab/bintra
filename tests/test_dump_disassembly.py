"""Guard tests: dump_bytes opt-in disassembly (algo/arith bench gap).

Measured 2026-12-22: BINTRA returned no instruction text, so loop-
structure algorithms were guessed from hex (4.5/8 and 5.5/8 vs raw
8/8). read_bytes(disassemble=True) must return real assembly lines,
declare its linear-sweep limits, and stay off by default.
"""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from binary_neural_engine import SurgicalBinaryPatcher, HAS_CAPSTONE


def _elf64_x86(code: bytes) -> bytes:
    header = bytearray(64)
    header[:4] = b"\x7fELF"
    header[4] = 2  # 64-bit
    header[5] = 1  # little endian
    struct.pack_into("<H", header, 18, 0x3E)  # e_machine x86-64
    return bytes(header) + code


class TestDumpDisassembly(unittest.TestCase):
    def _write(self, blob: bytes) -> str:
        fd, path = tempfile.mkstemp(suffix=".bin")
        with os.fdopen(fd, "wb") as fh:
            fh.write(blob)
        self.addCleanup(os.unlink, path)
        return path

    def test_off_by_default(self):
        path = self._write(_elf64_x86(b"\x31\xc0\xc3"))
        res = SurgicalBinaryPatcher.read_bytes(path, 64, 3)
        self.assertNotIn("disassembly", res)
        self.assertEqual(res["hex"], "31c0c3")

    @unittest.skipUnless(HAS_CAPSTONE, "capstone not installed")
    def test_disassembly_returns_instruction_text(self):
        # xor eax,eax ; ret  -- plus a shift gate: mov eax,edi; shl eax,3; ret
        code = b"\x31\xc0\xc3\x89\xf8\xc1\xe0\x03\xc3"
        path = self._write(_elf64_x86(code))
        res = SurgicalBinaryPatcher.read_bytes(path, 64, len(code), disassemble=True)
        dis = res["disassembly"]
        self.assertEqual(dis["status"], "ok")
        self.assertEqual(dis["architecture_basis"], "elf_e_machine_x86_64")
        self.assertTrue(dis["complete"])
        self.assertEqual(dis["bytes_decoded"], len(code))
        joined = "\n".join(dis["lines"])
        self.assertIn("xor eax, eax", joined)
        self.assertIn("shl eax, 3", joined)
        self.assertEqual(len(dis["ret_offsets"]), 2)
        self.assertIn("linear_sweep", dis["method"])
        self.assertIn("instruction boundary", dis["limits"])

    @unittest.skipUnless(HAS_CAPSTONE, "capstone not installed")
    def test_unknown_header_declares_default(self):
        path = self._write(b"\x00" * 64 + b"\x31\xc0\xc3")
        res = SurgicalBinaryPatcher.read_bytes(path, 64, 3, disassemble=True)
        self.assertIn("default_x86_64", res["disassembly"]["architecture_basis"])

    @unittest.skipUnless(HAS_CAPSTONE, "capstone not installed")
    def test_unsupported_machine_declared_not_faked(self):
        header = bytearray(64)
        header[:4] = b"\x7fELF"
        header[4] = 2
        header[5] = 1
        struct.pack_into("<H", header, 18, 0x28)  # ARM (32-bit), unsupported
        path = self._write(bytes(header) + b"\x00\x00\xa0\xe1")
        res = SurgicalBinaryPatcher.read_bytes(path, 64, 4, disassemble=True)
        self.assertEqual(res["disassembly"]["status"], "unsupported")
        self.assertEqual(res["disassembly"]["lines"], [])


if __name__ == "__main__":
    unittest.main()
