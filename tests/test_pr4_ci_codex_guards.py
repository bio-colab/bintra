"""Guards for PR #4 findings: Codex review + Cross-Platform CI.

1. ELF dependency audit must compare machine type, not only ELF class:
   an AArch64 libc beside an x86-64 binary is ELF64 on both sides yet
   unloadable, and must not earn a HEALTHY verdict.
2. Embedded-data audit input is bounded: inspecting a file larger than
   MAX_SCAN_BYTES scans exactly MAX_SCAN_BYTES and declares truncation
   (the inspector must not load the whole target into memory).
"""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from binary_inspector import BinaryFormatInspector  # noqa: E402
from embedded_data_audit import MAX_SCAN_BYTES  # noqa: E402
from windows_intelligence.dependency_resolver import (  # noqa: E402
    WindowsDependencyResolver,
)


def _elf64(machine: int) -> bytes:
    """Minimal 64-byte ELF64 header, no program headers."""
    hdr = bytearray(64)
    hdr[:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # little-endian
    hdr[6] = 1  # version
    struct.pack_into("<H", hdr, 16, 3)  # ET_DYN
    struct.pack_into("<H", hdr, 18, machine)
    struct.pack_into("<I", hdr, 20, 1)
    struct.pack_into("<H", hdr, 52, 64)  # e_ehsize
    return bytes(hdr)


class TestElfMachineMismatch(unittest.TestCase):
    def test_aarch64_libc_beside_x86_64_binary_is_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            binary = os.path.join(td, "prog")
            with open(binary, "wb") as fh:
                fh.write(_elf64(62))  # x86-64
            with open(os.path.join(td, "libc.so.6"), "wb") as fh:
                fh.write(_elf64(183))  # AArch64, same ELF64 class
            res = WindowsDependencyResolver._audit_dependencies_linux(
                binary, custom_imports={"libc.so.6": []}, app_dir=td)
            self.assertEqual(res["verdict"], "DEPENDENCY_INTEGRITY_FAILURE")
            self.assertEqual(res["architecture_mismatches_count"], 1)
            mismatch = res["architecture_mismatches"][0]
            self.assertIn("x86-64", mismatch["binary_arch"])
            self.assertIn("AArch64", mismatch["dll_arch"])

    def test_matching_machine_stays_healthy(self):
        with tempfile.TemporaryDirectory() as td:
            binary = os.path.join(td, "prog")
            with open(binary, "wb") as fh:
                fh.write(_elf64(62))
            with open(os.path.join(td, "libc.so.6"), "wb") as fh:
                fh.write(_elf64(62))
            res = WindowsDependencyResolver._audit_dependencies_linux(
                binary, custom_imports={"libc.so.6": []}, app_dir=td)
            self.assertEqual(res["verdict"], "HEALTHY")
            self.assertEqual(res["architecture_mismatches_count"], 0)


class TestEmbeddedAuditBounded(unittest.TestCase):
    def test_oversized_file_scans_bounded_and_declares_truncation(self):
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "big.bin")
            with open(path, "wb") as fh:
                fh.write(b"\x00" * (MAX_SCAN_BYTES + 4096))
            res = BinaryFormatInspector.inspect(path)
            embedded = res["embedded_data"]
            self.assertEqual(embedded["scanned_bytes"], MAX_SCAN_BYTES)
            self.assertTrue(embedded["truncated"])


if __name__ == "__main__":
    unittest.main()
