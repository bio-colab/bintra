"""Regression coverage for targeted, read-only Windows queries."""
import hashlib
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))

from binary_neural_engine import BinaryFormatInspector, SurgicalBinaryPatcher
from bintra_mcp.tools.binary import BinaryToolsMixin
from bintra_mcp.tools.devices import DevicesToolsMixin
from bintra_mcp.tools.runtime import RuntimeTelemetryToolsMixin
from windows_intelligence import NativeDeviceInspector, ServiceManagerInspector
from windows_intelligence.device_intelligence import DeviceManagerInspector
from windows_intelligence.process_intelligence import FileUsageInspector, ProcessInventory, ServiceProcessMapper


class QueryAccuracy(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "sample.bin"
        self.path.write_bytes(b"abc")

    def test_device_filters_before_summary(self):
        def devices(class_filter=None, filter_problems_only=False, **kwargs):
            rows = [{"class": "AudioEndpoint"}, {"class": "DiskDrive", "has_problem": True}]
            return [r for r in rows if (not class_filter or class_filter.lower() in r["class"].lower())
                    and (not filter_problems_only or r.get("has_problem"))]
        with patch.object(DeviceManagerInspector, "_is_windows", return_value=True), \
                patch.object(NativeDeviceInspector, "enumerate_devices", side_effect=devices):
            query = DevicesToolsMixin()._tool_device_driver_intelligence
            for args, count in [({"class_filter": "diskdrive"}, 1), ({"problems_only": True}, 1),
                                ({"class_filter": "absent"}, 0), ({}, 2)]:
                result = query("", {"action": "device_classes", **args})
                self.assertEqual(result["total_devices"], count)
                self.assertEqual(result["total_classes"], count)
                if count == 1:
                    self.assertEqual(result["classes"][0]["class_name"], "DiskDrive")

    def test_service_configuration_only_for_matches(self):
        services = [{"service_name": "EventLog", "state": "RUNNING"}, {"service_name": "Other"}]
        with patch.object(ServiceManagerInspector, "enumerate_services", return_value=services), \
                patch.object(ServiceManagerInspector, "get_service_config") as config:
            config.return_value = {"start_type": "AUTO_START", "start_type_code": 2, "binary_path": "hidden"}
            call = DevicesToolsMixin()._tool_service_audit
            call("", {"active_only": True})
            config.assert_not_called()
            row = call("", {"service_name_filter": "eventlog"})["services"][0]
            config.assert_called_once_with("EventLog")
            self.assertEqual(row["start_type_code"], 2)
            self.assertNotIn("binary_path", row)
            config.return_value = None
            row = call("", {"service_name_filter": "eventlog"})["services"][0]
            self.assertIsNone(row["start_type_code"])
            self.assertEqual(row["state"], "RUNNING")

    def test_projected_metadata(self):
        args = {"file_path": str(self.path), "fields": ["file_size", "modified_utc"]}
        with patch.object(BinaryFormatInspector, "compute_sha256", side_effect=AssertionError):
            result = BinaryToolsMixin()._tool_inspect_binary("", args)
        self.assertEqual(set(result), set(args["fields"]))
        self.assertEqual(result["file_size"], 3)
        self.assertAlmostEqual(datetime.fromisoformat(result["modified_utc"]).timestamp(),
                               self.path.stat().st_mtime, places=5)
        default = BinaryFormatInspector.inspect(str(self.path))
        self.assertEqual(default["modified_utc"], result["modified_utc"])
        self.assertEqual(default["sha256"], hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(default["size"], 3)

    def test_bad_projection(self):
        for fields in ([], ["typo"], "file_size", [123]):
            with self.assertRaises(ValueError):
                BinaryToolsMixin()._tool_inspect_binary("", {"file_path": str(self.path), "fields": fields})

    def test_service_lookup_no_unrelated_process_paths(self):
        rows = [{"service_name": "one", "process_id": 8}, {"service_name": "two", "process_id": 9}]
        with patch.object(ServiceManagerInspector, "enumerate_services", return_value=rows), \
                patch.object(ProcessInventory, "enumerate_processes", side_effect=AssertionError):
            self.assertEqual([s["service_name"] for s in ServiceProcessMapper.get_services_for_process(8)], ["one"])

    def test_readability_independent_of_file_users(self):
        with patch.object(ProcessInventory, "enumerate_processes", return_value=[{"executable_name": "other.exe"}]), \
                patch.object(ProcessInventory, "get_process_image_path") as lookup:
            result = FileUsageInspector._usage_report(str(self.path), [{"process_id": 4}])
            self.assertTrue(result["is_locked"])
            self.assertTrue(result["readable"])
            self.assertFalse(result["usage_breakdown"]["has_exclusive_lock"])
            lookup.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Win32 sharing modes")
    def test_exclusive_and_release(self):
        import _winapi
        handle = _winapi.CreateFile(str(self.path), _winapi.GENERIC_READ, 0, 0, 3, 0, 0)
        try:
            with self.assertRaises(OSError) as caught:
                SurgicalBinaryPatcher.read_bytes(str(self.path), 0, 1)
            self.assertEqual(getattr(caught.exception, "winerror", None), 32)
            with patch.object(ProcessInventory, "enumerate_processes", return_value=[]):
                report = FileUsageInspector._usage_report(str(self.path), [])
                self.assertFalse(report["readable"])
                self.assertEqual(report["winerror"], 32)
                self.assertEqual(report["error_category"], "sharing_violation")
        finally:
            _winapi.CloseHandle(handle)
        self.assertEqual(SurgicalBinaryPatcher.read_bytes(str(self.path), 0, 1)["hex"], "61")

    @unittest.skipUnless(os.name == "nt", "Windows process snapshot")
    def test_process_projection(self):
        fields = ["process_id", "executable_name"]
        with patch.object(ProcessInventory, "get_process_image_path", side_effect=AssertionError):
            result = RuntimeTelemetryToolsMixin()._tool_process_resource_audit(
                "", {"action": "audit_process", "pid": os.getpid(), "fields": fields})
        self.assertEqual(result["process_id"], os.getpid())
        self.assertTrue(result["executable_name"])
        self.assertNotIn("memory", result)

    @unittest.skipUnless(os.name == "nt", "Win32 sharing modes")
    def test_mcp_sharing_error_survives_target_registration(self):
        import _winapi
        from mcp_server import BintraMcpServer
        with tempfile.TemporaryDirectory() as workspace:
            server = BintraMcpServer(workspace_root=workspace)
            handle = _winapi.CreateFile(str(self.path), _winapi.GENERIC_READ, 0, 0, 3, 0, 0)
            try:
                for name, args in [("bintra_dump_bytes", {"offset": 0, "length": 1}),
                                   ("bintra_process_resource_audit", {"action": "find_file_locks"}),
                                   ("bintra_inspect_binary", {})]:
                    result = server.handle_tools_call({"name": name, "arguments": {
                        "file_path": str(self.path), **args}})
                    self.assertTrue(result["isError"])
                    error = result["structuredContent"]
                    self.assertEqual(error["winerror"], 32)
                    self.assertEqual(error["error_category"], "sharing_violation")
                    self.assertFalse(error["readable"])
            finally:
                _winapi.CloseHandle(handle)

    @unittest.skipUnless(os.name == "nt", "Windows process filtering")
    def test_filtered_inventory_skips_unrelated_telemetry(self):
        from windows_intelligence.process_intelligence import TaskManagerInspector
        from unittest.mock import Mock
        k32 = Mock()
        k32.OpenProcess.return_value = None
        rows = [{"process_id": 101, "executable_name": "one.exe"},
                {"process_id": 102, "executable_name": "two.exe"}]
        with patch.object(ProcessInventory, "enumerate_processes", return_value=rows), \
                patch.object(TaskManagerInspector, "_get_k32", return_value=k32):
            result = TaskManagerInspector.list_processes(query="two")
            self.assertEqual(result["total_processes"], 2)
            self.assertEqual(result["matched_processes"], 1)
            self.assertEqual(k32.OpenProcess.call_count, 1)
            self.assertEqual(k32.OpenProcess.call_args.args[-1], 102)

    @unittest.skipUnless(os.name == "nt", "Windows SetupAPI")
    def test_class_inventory_avoids_unused_driver_queries(self):
        from unittest.mock import Mock
        api, cm = Mock(), Mock()
        api.SetupDiGetClassDevsW.return_value = 1
        api.SetupDiEnumDeviceInfo.side_effect = [True, False]
        api.SetupDiGetDeviceInstanceIdW.return_value = False
        cm.CM_Get_DevNode_Status.return_value = 0
        with patch.object(NativeDeviceInspector, "_get_setupapi_library", return_value=(api, cm)), \
                patch.object(NativeDeviceInspector, "_read_device_property", return_value="DiskDrive"), \
                patch.object(NativeDeviceInspector, "_read_multi_sz_property", return_value=[]) as ids:
            result = DeviceManagerInspector.get_device_classes()
            self.assertEqual(result["classes"][0]["healthy_count"], 1)
            ids.assert_not_called()
            cm.CM_Get_Parent.assert_not_called()
            api.SetupDiDestroyDeviceInfoList.assert_called_once_with(1)
