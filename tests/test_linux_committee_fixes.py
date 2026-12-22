# -*- coding: utf-8 -*-
"""Regression tests for fixes recommended by the specialist review committee."""

import json
import os
import struct
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
class TestCommitteeSecurityAndCorrectness(unittest.TestCase):
    def test_journalctl_rejects_leading_dash_filters(self):
        from windows_intelligence.runtime_telemetry.event_log_collector import EventLogCollector

        r1 = EventLogCollector.query_linux_events(unit="--vacuum-time=1s")
        r2 = EventLogCollector.query_linux_events(priority="-0")
        self.assertEqual(r1["status"], "error")
        self.assertEqual(r2["status"], "error")

    def test_journalctl_empty_exit0_does_not_fallback_to_syslog(self):
        from windows_intelligence.runtime_telemetry.event_log_collector import EventLogCollector

        empty_ok = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch("os.path.isfile", side_effect=lambda p: p == "/usr/bin/journalctl"), \
                patch("os.access", return_value=True), \
                patch("subprocess.run", return_value=empty_ok):
            res = EventLogCollector.query_linux_events(limit=5, unit="nonexistent.service")
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["backend"], "journalctl_json")
        self.assertEqual(res["events"], [])
        self.assertTrue(res["filter_applied"])

    def test_cpython_rejects_unrecognized_object_type(self):
        from windows_intelligence.runtime_telemetry.cpython_memory_forensics import CPythonMemoryForensics

        for bad in ("str", "int", "dict"):
            res = CPythonMemoryForensics.inspect_live_process(os.getpid(), id("abc"), bad)
            self.assertEqual(res["status"], "error")
            self.assertIn("Unsupported object_type", res["error"])

    def test_pylong_24byte_zero_buffer_accepted(self):
        from windows_intelligence.runtime_telemetry.cpython_memory_forensics import CPythonMemoryForensics

        buf311 = struct.pack("<qQq", 1, 0x100000, 0)
        buf312 = struct.pack("<qQQ", 1, 0x100000, 1)  # sign=1 (zero), ndigits=0
        r311 = CPythonMemoryForensics.inspect_pylong_buffer(buf311, python_version=(3, 11))
        r312 = CPythonMemoryForensics.inspect_pylong_buffer(buf312, python_version=(3, 12))
        self.assertEqual(r311["status"], "ok")
        self.assertEqual(r311["decoded_value"], 0)
        self.assertEqual(r312["status"], "ok")
        self.assertEqual(r312["decoded_value"], 0)

    def test_probe_linux_tracing_rejects_empty_tracefs_dir(self):
        from windows_intelligence.runtime_telemetry import EtwLiveCaptureSession

        with patch("shutil.which", return_value=None), \
                patch("os.path.isdir", side_effect=lambda p: p == "/sys/kernel/tracing"), \
                patch("os.path.isfile", return_value=False):
            probe = EtwLiveCaptureSession.probe_linux_tracing_backends()
        self.assertFalse(probe["backends"]["tracefs"]["available"])
        self.assertEqual(probe["status"], "unsupported")

    def test_cli_capabilities_accepts_format_json(self):
        proc = subprocess.run(
            [sys.executable, "-m", "cli", "capabilities", "--format", "json", "--summary"],
            capture_output=True, text=True, timeout=15, check=False,
            env={**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")},
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertIn(data.get("status"), ("ok", "success"))
