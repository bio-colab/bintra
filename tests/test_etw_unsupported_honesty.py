# -*- coding: utf-8 -*-
"""
Guard tests: ETW capture honesty on non-Windows hosts (strategy cycle
after the CFF campaign; declared limit from the full-power sweep).

Before: capabilities said bintra_etw_capture host_supported=false /
windows_native on Linux, yet start_session returned status="success",
mode="SIMULATED", is_running=True and the CLI/MCP slept out the full
duration on a phantom trace. Now: default is explicit "unsupported"
with no fabricated events and no success status; simulated mode is
explicit opt-in only and reports status="simulated", never "success".
Windows native path is untouched (its tests stay Windows-only).
"""

import os
import sys
import time
import unittest
import unittest.mock as mock

SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from windows_intelligence.runtime_telemetry import EtwLiveCaptureSession


class TestEtwUnsupportedHonesty(unittest.TestCase):

    def test_default_non_windows_is_unsupported_not_simulated_success(self):
        with mock.patch.object(os, "name", "posix"):
            sess = EtwLiveCaptureSession(session_name="GuardDefault")
            res = sess.start_session()
            self.assertEqual(res["status"], "unsupported")
            self.assertNotEqual(res["status"], "success")
            self.assertEqual(res["mode"], "UNSUPPORTED")
            self.assertFalse(res["is_simulated"])
            self.assertFalse(res["host_supported"])
            self.assertFalse(res["etw_native_consumer_active"])
            self.assertEqual(res["source"], "none")
            self.assertIn("Windows NT", res["reason"])
            self.assertFalse(sess.is_running)
            # No fabricated events.
            self.assertEqual(sess.get_timeline(), [])

    def test_stop_after_unsupported_is_not_started(self):
        with mock.patch.object(os, "name", "posix"):
            sess = EtwLiveCaptureSession(session_name="GuardStop")
            sess.start_session()
            stop = sess.stop_session()
            self.assertEqual(stop["status"], "not_started")
            self.assertEqual(stop["duration_seconds"], 0.0)
            self.assertEqual(stop["captured_events_buffered"], 0)

    def test_simulated_is_explicit_opt_in_and_never_success(self):
        with mock.patch.object(os, "name", "posix"):
            sess = EtwLiveCaptureSession(session_name="GuardOptIn", allow_simulated=True)
            res = sess.start_session()
            self.assertEqual(res["status"], "simulated")
            self.assertNotEqual(res["status"], "success")
            self.assertTrue(res["is_simulated"])
            self.assertTrue(res["simulated_opt_in"])
            self.assertFalse(res["host_supported"])
            self.assertTrue(sess.is_running)
            self.assertEqual(sess.stop_session()["status"], "stopped")

    @unittest.skipIf(os.name == "nt", "Linux honesty path; Windows keeps native capture")
    def test_mcp_capture_unsupported_and_no_phantom_sleep(self):
        from mcp_server import BintraMcpServer
        server = BintraMcpServer()
        t0 = time.time()
        res = server.dispatch_tool(
            "bintra_etw_capture",
            {"session_name": "GuardMcp", "duration_seconds": 5.0},
        )
        elapsed = time.time() - t0
        self.assertEqual(res["status"], "unsupported")
        self.assertEqual(res["session_info"]["status"], "unsupported")
        self.assertFalse(res["session_info"]["is_simulated"])
        self.assertEqual(res["events_count"], 0)
        self.assertEqual(res["stop_info"]["status"], "not_started")
        # Must not sleep out the 5s duration on a trace that never ran.
        self.assertLess(elapsed, 2.5)

    @unittest.skipIf(os.name == "nt", "Linux honesty path; Windows keeps native capture")
    def test_capabilities_and_capture_agree_on_linux(self):
        from mcp_server import BintraMcpServer
        server = BintraMcpServer()
        caps = server.dispatch_tool("bintra_list_capabilities", {})
        entry = next(t for t in caps["tools"] if t["name"] == "bintra_etw_capture")
        self.assertEqual(entry["environment"], "windows_native")
        self.assertFalse(entry["host_supported"])
        res = server.dispatch_tool(
            "bintra_etw_capture",
            {"session_name": "GuardAgree", "duration_seconds": 0.1},
        )
        # The contradiction this cycle closed: catalog said unsupported
        # while capture claimed simulated success.
        self.assertEqual(res["status"], "unsupported")
        self.assertEqual(
            res["session_info"]["host_supported"], entry["host_supported"]
        )


if __name__ == "__main__":
    unittest.main()
