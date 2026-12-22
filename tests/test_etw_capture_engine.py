# -*- coding: utf-8 -*-
"""
Test Suite for Real-Time ETW Capture & Telemetry Timeline Engine.
Verifies session lifecycle, event buffering, PID filtering,
timeline correlation (churn & late DLL injection), and MCP / CLI integration.
"""

import os
import sys
import time
import unittest

SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from windows_intelligence.runtime_telemetry import (
    EtwLiveCaptureSession,
    EtwEventRecord,
    EtwTimelineCorrelator,
)


class TestEtwCaptureEngine(unittest.TestCase):
    """Verifies ETW live capture session management and timeline correlation invariants."""

    def test_etw_event_record_serialization(self):
        """Verifies EtwEventRecord field extraction and dictionary formatting."""
        ev = EtwEventRecord(
            timestamp=1700000000.1234,
            provider_name="Microsoft-Windows-Kernel-Process",
            event_id=1,
            pid=1234,
            tid=5678,
            event_type="PROCESS_START",
            details={"image_name": "worker.exe", "command_line": "--worker 1"}
        )
        d = ev.to_dict()
        self.assertEqual(d["provider_name"], "Microsoft-Windows-Kernel-Process")
        self.assertEqual(d["pid"], 1234)
        self.assertEqual(d["tid"], 5678)
        self.assertEqual(d["event_type"], "PROCESS_START")
        self.assertIn("image_name", d["details"])
        self.assertIn(":", d["time_str"])

    def test_session_lifecycle_and_ring_buffer(self):
        """Verifies session startup, event ingestion, PID filtering, and teardown."""
        # allow_simulated: explicit opt-in so the manual-event ring buffer
        # can be exercised on non-Windows hosts; default is unsupported.
        session = EtwLiveCaptureSession(session_name="TestDiagnosticTrace", target_pid=4242, max_buffer_events=10, allow_simulated=True)
        start_res = session.start_session()
        self.assertTrue(session.is_running)
        self.assertIn(start_res["status"], ["success", "non_elevated", "simulated"])

        t0 = time.time()
        # Ingest events: matching PID and non-matching PID
        ev_match = EtwEventRecord(t0, "Microsoft-Windows-Kernel-Process", 1, 4242, 100, "THREAD_START")
        ev_other = EtwEventRecord(t0 + 0.1, "Microsoft-Windows-Kernel-Process", 1, 9999, 200, "THREAD_START")
        ev_global = EtwEventRecord(t0 + 0.2, "Microsoft-Windows-Kernel-Memory", 10, 0, 0, "SYSTEM_MEMORY_LOW")

        session.record_event(ev_match)
        session.record_event(ev_other)  # Should be filtered out by target_pid=4242
        session.record_event(ev_global)  # Should be preserved (pid=0 global)

        timeline = session.get_timeline()
        self.assertEqual(len(timeline), 2)
        pids = [e["pid"] for e in timeline]
        self.assertIn(4242, pids)
        self.assertNotIn(9999, pids)

        stop_res = session.stop_session()
        self.assertFalse(session.is_running)
        self.assertEqual(stop_res["status"], "stopped")

    def test_context_manager_clean_teardown(self):
        """Verifies that EtwLiveCaptureSession context manager closes handles automatically."""
        with EtwLiveCaptureSession(session_name="CtxTestTrace", allow_simulated=True) as s:
            self.assertTrue(s.is_running)
        self.assertFalse(s.is_running)

    def test_timeline_correlator_memory_churn_detection(self):
        """Verifies correlation engine flags memory churn preceding a crash."""
        crash_t = time.time()
        events = [
            EtwEventRecord(crash_t - 2.5, "Kernel-Memory", 1, 1000, 10, "VIRTUAL_ALLOC", details={"size": 65536}).to_dict(),
            EtwEventRecord(crash_t - 1.2, "Kernel-Memory", 2, 1000, 10, "VIRTUAL_FREE", details={"size": 65536}).to_dict(),
            EtwEventRecord(crash_t - 0.3, "Kernel-Process", 3, 1000, 10, "THREAD_CRASH", details={"code": "0xc0000005"}).to_dict(),
        ]

        report = EtwTimelineCorrelator.correlate_crash_timeline(events, crash_timestamp=crash_t)
        self.assertEqual(report["events_count"], 3)
        self.assertEqual(report["temporal_verdict"], "TEMPORAL_MEMORY_CHURN_DETECTED")
        self.assertTrue(any(f["category"] == "MEMORY_DEALLOCATION" for f in report["causality_findings"]))

        # Check Markdown generation
        md_text = EtwTimelineCorrelator.format_markdown(report)
        self.assertIn("# Bintra ETW Diagnostic Timeline Correlation", md_text)
        self.assertIn("TEMPORAL_MEMORY_CHURN_DETECTED", md_text)

    def test_timeline_correlator_late_module_injection_detection(self):
        """Verifies detection of dynamic modules loaded immediately prior to a fault."""
        crash_t = time.time()
        events = [
            EtwEventRecord(crash_t - 1.0, "Kernel-Process", 5, 2000, 20, "IMAGE_LOAD", details={"image_name": "injected_hook.dll"}).to_dict()
        ]
        report = EtwTimelineCorrelator.correlate_crash_timeline(events, crash_timestamp=crash_t)
        self.assertEqual(report["temporal_verdict"], "LATE_MODULE_INJECTION_DETECTED")
        self.assertTrue(any(f["category"] == "DYNAMIC_IMAGE_LOAD" for f in report["causality_findings"]))

    def test_mcp_etw_capture_tool_dispatch(self):
        """Verifies that native MCP server exposes and dispatches bintra_etw_capture."""
        from mcp_server import BintraMcpServer
        server = BintraMcpServer()

        tool_names = [t["name"] for t in server.handle_tools_list({})["tools"]]
        self.assertIn("bintra_etw_capture", tool_names)

        # Check security metadata
        cap, mode, target = server.TOOL_SECURITY_METADATA["bintra_etw_capture"]
        self.assertEqual(cap, "cap.event_log.read")
        self.assertEqual(mode, "EXECUTE")

        # Execute short capture
        res = server.dispatch_tool("bintra_etw_capture", {"duration_seconds": 0.1})
        self.assertIn("events_count", res)
        self.assertIn("temporal_verdict", res)
        self.assertIn("session_info", res)

    def test_event_log_collector_generic_query(self):
        """Verifies generic event query on Windows Event Log channels."""
        from windows_intelligence.runtime_telemetry.event_log_collector import EventLogCollector
        evs = EventLogCollector.query_events("Application", limit=5)
        self.assertIsInstance(evs, list)
        if evs:
            e0 = evs[0]
            self.assertIn("time_created", e0)
            self.assertIn("provider_name", e0)
            self.assertIn("event_id", e0)
            self.assertIn("level", e0)

    def test_etw_controller_dynamic_provider_enumeration(self):
        """Verifies dynamic ETW provider enumeration via TDH."""
        from windows_intelligence.runtime_telemetry.etw_controller import EtwController
        res = EtwController.enumerate_registered_providers(limit=10)
        self.assertIn(res["status"], ["success", "not_applicable"])
        if sys.platform.startswith("linux"):
            # Tracefs categories, explicitly not ETW providers; counts must
            # match what was actually readable, never inflated.
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["audit_method"], "LINUX_TELEMETRY_AUDIT")
            self.assertIn("not ETW providers", res["note"])
            self.assertEqual(res["matched_count"], len(res["providers"]))
            if not res["tracefs_events_readable"]:
                self.assertEqual(res["total_system_providers"], 0)
                self.assertEqual(res["providers"], [])
        elif res["status"] == "success":
            self.assertGreater(res["total_system_providers"], 100)
            self.assertGreaterEqual(len(res["providers"]), 1)

    def test_etw_controller_active_kernel_providers(self):
        """Verifies querying active kernel ETW provider GUIDs."""
        from windows_intelligence.runtime_telemetry.etw_controller import EtwController
        res = EtwController.audit_active_kernel_providers(limit=10)
        self.assertIn(res["status"], ["success", "not_applicable"])
        if sys.platform.startswith("linux"):
            # ftrace state, explicitly not ETW kernel providers; no GUIDs
            # are fabricated on Linux.
            self.assertEqual(res["status"], "success")
            self.assertEqual(res["audit_method"], "LINUX_TELEMETRY_AUDIT")
            self.assertIn("not ETW kernel providers", res["note"])
            self.assertEqual(res["active_kernel_providers_count"], 0)
            self.assertEqual(res["sample_guids"], [])
        elif res["status"] == "success":
            self.assertGreater(res["active_kernel_providers_count"], 100)
            self.assertGreaterEqual(len(res["sample_guids"]), 1)

    def test_etw_controller_query_provider_instances(self):
        """Verifies querying instance PIDs and enable counts for a specific provider."""
        from windows_intelligence.runtime_telemetry.etw_controller import EtwController
        res = EtwController.query_provider_instances("{E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4}")
        if sys.platform.startswith("linux"):
            # No Linux equivalent: honest unsupported, with the reason named.
            self.assertEqual(res["status"], "unsupported")
            self.assertEqual(res["audit_method"], "LINUX_TELEMETRY_AUDIT")
            self.assertIn("no Linux equivalent", res["reason"])
        else:
            self.assertIn(res["status"], ["active", "dormant", "not_applicable"])

    def test_timeline_correlator_extended_causality(self):
        """Verifies detection of RestartManager file lock contention and GPU TDR resets."""
        crash_t = time.time()
        events = [
            EtwEventRecord(crash_t - 2.0, "Microsoft-Windows-RestartManager", 10000, 1234, 10, "RESTART_MANAGER_LOCK").to_dict(),
            EtwEventRecord(crash_t - 0.5, "Microsoft-Windows-DXGI", 1, 1234, 10, "DEVICE_REMOVED").to_dict(),
        ]
        report = EtwTimelineCorrelator.correlate_crash_timeline(events, crash_timestamp=crash_t)
        self.assertIn(report["temporal_verdict"], ["GRAPHICS_PIPELINE_RESET_DETECTED", "FILE_LOCK_CONTENTION_DETECTED"])
        cats = [f["category"] for f in report["causality_findings"]]
        self.assertIn("RESOURCE_LOCK_CONTENTION", cats)
        self.assertIn("GRAPHICS_TDR_DEVICE_REMOVAL", cats)
        self.assertIn("event_sources", report)

    def test_event_log_classification_no_shadowing(self):
        """Verifies System channel EventID 1001/41 is classified as KERNEL_POWER_OR_BUGCHECK (not shadowed by WER 1001)."""
        self.assertEqual(
            EtwLiveCaptureSession._classify_event_log_record("System", 1001, "CRITICAL"),
            "KERNEL_POWER_OR_BUGCHECK"
        )
        self.assertEqual(
            EtwLiveCaptureSession._classify_event_log_record("System", 41, "CRITICAL"),
            "KERNEL_POWER_OR_BUGCHECK"
        )
        self.assertEqual(
            EtwLiveCaptureSession._classify_event_log_record("Application", 1001, "INFO"),
            "WER_REPORT"
        )
        self.assertEqual(
            EtwLiveCaptureSession._classify_event_log_record("Application", 1000, "ERROR"),
            "APPLICATION_ERROR"
        )

    def test_explicit_pid_timeline_excludes_pid_zero_and_preserves_provenance(self):
        """Verifies get_timeline(pid=X) does not leak pid==0 events and EtwEventRecord tracks source provenance."""
        session = EtwLiveCaptureSession(session_name="FilterTest", target_pid=None)
        t0 = time.time()
        ev_app = EtwEventRecord(t0, "Kernel-Process", 1, 7777, 11, "THREAD_START")
        ev_zero = EtwEventRecord(t0 + 0.1, "Kernel-Power", 41, 0, 0, "KERNEL_POWER_OR_BUGCHECK", source="event_log_polling")
        self.assertEqual(ev_app.to_dict()["source"], "synthetic_manual")
        self.assertEqual(ev_zero.to_dict()["source"], "event_log_polling")

        session.record_event(ev_app)
        session.record_event(ev_zero)

        strict_tl = session.get_timeline(pid=7777)
        self.assertEqual(len(strict_tl), 1)
        self.assertEqual(strict_tl[0]["pid"], 7777)

        with_global = session.get_timeline(pid=7777, include_global=True)
        self.assertEqual(len(with_global), 2)

        report = EtwTimelineCorrelator.correlate_crash_timeline(with_global, crash_timestamp=t0 + 1.0)
        self.assertEqual(report["temporal_verdict"], "KERNEL_BUGCHECK_RECORDED")
        self.assertEqual(report["event_sources"].get("synthetic_manual"), 1)
        self.assertEqual(report["event_sources"].get("event_log_polling"), 1)

    def test_timeline_correlator_normal_module_load_not_injection(self):
        """Verifies that ordinary dynamic module loads without injection evidence are classified as DYNAMIC_MODULE_LOAD_OBSERVED."""
        t_now = time.time()
        # Case 1: Live trace (no crash)
        live_events = [
            EtwEventRecord(t_now - 1.0, "Kernel-Process", 5, 2000, 20, "IMAGE_LOAD", details={"image_name": "uxtheme.dll", "base_address": "0x7ffd0000"}).to_dict()
        ]
        live_report = EtwTimelineCorrelator.correlate_crash_timeline(live_events, crash_timestamp=None)
        self.assertEqual(live_report["temporal_verdict"], "DYNAMIC_MODULE_LOAD_OBSERVED")
        self.assertIn("no injection indicators evidenced", live_report["causality_findings"][0]["description"])

        # Case 2: Post-crash trace with normal module load (no injection evidence)
        crash_report = EtwTimelineCorrelator.correlate_crash_timeline(live_events, crash_timestamp=t_now)
        self.assertEqual(crash_report["temporal_verdict"], "DYNAMIC_MODULE_LOAD_OBSERVED")
        self.assertIn("no injection indicators evidenced", crash_report["causality_findings"][0]["description"])


if __name__ == "__main__":
    unittest.main()
