# -*- coding: utf-8 -*-
"""Regression tests for Linux compatibility fixes on bintra-muse."""

import os
import struct
import sys
import unittest
from unittest.mock import patch


class TestCPythonPyAsciiVersionLayouts(unittest.TestCase):
    def _build_pyascii(self, text: str, header_size: int) -> bytes:
        encoded = text.encode("ascii")
        # kind=1 (<<2), compact=1 (<<5), ascii=1 (<<6)
        state = (1 << 2) | (1 << 5) | (1 << 6)
        base = struct.pack("<qQqqII", 1, 0x100000, len(encoded), 0x1234, state, 0)
        pad = b"\x00" * (header_size - len(base))
        return base + pad + encoded + b"\x00"

    def test_py311_48byte_header(self):
        from windows_intelligence.runtime_telemetry.cpython_memory_forensics import CPythonMemoryForensics
        buf = self._build_pyascii("hello_linux_311", header_size=48)
        res = CPythonMemoryForensics.inspect_pyascii_buffer(buf, python_version=(3, 11))
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["header_size_bytes"], 48)
        self.assertEqual(res["value_preview"], "hello_linux_311")

    def test_py312_40byte_header(self):
        from windows_intelligence.runtime_telemetry.cpython_memory_forensics import CPythonMemoryForensics
        buf = self._build_pyascii("hello_linux_312", header_size=40)
        res = CPythonMemoryForensics.inspect_pyascii_buffer(buf, python_version=(3, 12))
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["header_size_bytes"], 40)
        self.assertEqual(res["value_preview"], "hello_linux_312")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
class TestLinuxCommandFallbacks(unittest.TestCase):
    def test_missing_linux_binary_returns_unsupported(self):
        from windows_intelligence.command_engine.command_catalog import CommandCatalog
        from windows_intelligence.command_engine.cmd_executor import CommandExecutor
        with patch.object(CommandCatalog, "resolve_executable_path", return_value=None):
            res = CommandExecutor.execute("uptime")
        self.assertEqual(res["status"], "unsupported")
        self.assertEqual(res.get("missing_binary"), "uptime")
        self.assertIn("uptime", res["error"])

    @unittest.skipUnless(os.path.isfile("/proc/modules") and os.access("/proc/modules", os.R_OK), "/proc/modules absent")
    def test_driver_list_proc_modules_fallback(self):
        from windows_intelligence.command_engine.command_catalog import CommandCatalog
        from windows_intelligence.command_engine.cmd_executor import CommandExecutor
        with patch.object(CommandCatalog, "resolve_executable_path", return_value=None):
            res = CommandExecutor.execute("driver_list")
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["audit_method"], "LINUX_PROC_MODULES_FALLBACK")
        self.assertIn("Module", res["data"]["raw_text"])

    def test_network_inspector_getifaddrs_without_ip_binary(self):
        from windows_intelligence.system_introspection.network_inspector import NetworkHardwareInspector
        with patch("shutil.which", return_value=None):
            res = NetworkHardwareInspector.audit_network_adapters()
        self.assertEqual(res["status"], "success")
        self.assertEqual(res.get("address_source"), "getifaddrs")
        lo = next(a for a in res["adapters"] if a["friendly_name"] == "lo")
        self.assertTrue(any(addr.startswith("127.0.0.1") for addr in lo["ipv4_addresses"]))
