# -*- coding: utf-8 -*-
"""Tests for Phase 2 Linux alternatives to Windows-only modules."""

import json
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
class TestLinuxEventLogCollector(unittest.TestCase):
    def test_journalctl_json_parsing(self):
        from windows_intelligence.runtime_telemetry.event_log_collector import EventLogCollector

        sample_line = json.dumps({
            "__REALTIME_TIMESTAMP": "1734890000000000",
            "_SYSTEMD_UNIT": "ssh.service",
            "PRIORITY": "6",
            "_PID": "1234",
            "MESSAGE": "Accepted publickey for test",
        })
        fake_proc = SimpleNamespace(returncode=0, stdout=sample_line + "\n", stderr="")
        with patch("os.path.isfile", side_effect=lambda x: x == "/usr/bin/journalctl"), \
                patch("os.access", return_value=True), \
                patch("subprocess.run", return_value=fake_proc):
            res = EventLogCollector.query_linux_events(limit=5)
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["backend"], "journalctl_json")
        self.assertEqual(len(res["events"]), 1)
        self.assertEqual(res["events"][0]["provider"], "ssh.service")
        self.assertEqual(res["events"][0]["pid"], 1234)
        self.assertIn("Accepted publickey", res["events"][0]["message"])

    def test_unsupported_when_no_journalctl_or_syslog(self):
        from windows_intelligence.runtime_telemetry.event_log_collector import EventLogCollector

        with patch("shutil.which", return_value=None), \
                patch("os.path.isfile", return_value=False):
            res = EventLogCollector.query_linux_events(limit=5)
        self.assertEqual(res["status"], "unsupported")
        self.assertEqual(res["backend"], "none")
        self.assertEqual(res["events"], [])


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
class TestLinuxLiveTelemetryMultiSample(unittest.TestCase):
    def test_multi_sample_linux_performance_with_pid(self):
        from windows_intelligence.process_intelligence import live_telemetry as live

        res = live.performance(samples=2, interval_ms=100, pid=os.getpid())
        self.assertIn(res["status"], ("success", "partial"))
        self.assertEqual(res["audit_method"], "LINUX_PROC_MULTI_SAMPLE")
        self.assertEqual(res["samples"], 2)
        self.assertEqual(len(res["timeline"]), 1)
        sys_entry = res["timeline"][0]["system"]
        self.assertIsNotNone(sys_entry["ram_pct"])
        self.assertIsNotNone(sys_entry["total_bytes"])
        tgt = res["timeline"][0]["target_process"]
        self.assertEqual(tgt["pid"], os.getpid())
        self.assertTrue(tgt["accessible"])
        self.assertIn("vmsize_note", res["semantic_notes"])


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux only")
class TestLinuxEtwProbeAndHonesty(unittest.TestCase):
    def test_probe_linux_tracing_backends_read_only(self):
        from windows_intelligence.runtime_telemetry import EtwLiveCaptureSession

        probe = EtwLiveCaptureSession.probe_linux_tracing_backends()
        self.assertIn(probe["status"], ("available", "unsupported"))
        self.assertEqual(probe["audit_method"], "LINUX_TRACING_CAPABILITY_PROBE")
        for key in ("tracefs", "perf", "strace", "bpftrace"):
            self.assertIn(key, probe["backends"])
            self.assertIn("available", probe["backends"][key])

        # Honesty invariant: start_session must remain unsupported on Linux
        sess = EtwLiveCaptureSession(session_name="Phase2Guard")
        res = sess.start_session()
        self.assertEqual(res["status"], "unsupported")
        self.assertFalse(res["is_simulated"])

    def test_windows_only_modules_import_cleanly_on_linux(self):
        import windows_intelligence.registry_intelligence.registry_reader  # noqa: F401
        import windows_intelligence.registry_intelligence.registry_editor  # noqa: F401
        import windows_intelligence.system_introspection.native_evidence  # noqa: F401
        import windows_intelligence.system_introspection.platform_evidence  # noqa: F401
