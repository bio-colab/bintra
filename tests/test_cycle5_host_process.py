# -*- coding: utf-8 -*-
"""Cycle-5 ground-truth regressions: host/process intelligence.

Proven on this VM 2026-12-17 against /proc, /sys, systemctl and ss:
- port-audit --port ignored in default "all" mode (32 ports for ttyS0)
- service buckets summed to 89 of 90 with a transitional unit
- handle_count=0 for a process whose /proc/<pid>/fd is permission-denied
- 7 zero-size loop placeholders counted as physical drives; root overlay
  volume missing from logical_volumes
- drivers_sample truncated at 10 of 19 with no declaration
"""
import os
import sys
import unittest
from unittest import mock

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux host/process")
class TestCycle5HostProcess(unittest.TestCase):

    def test_port_audit_all_mode_honours_target(self):
        from windows_intelligence.system_introspection.port_inspector import (
            PortInspector)
        r = PortInspector.audit_all_ports(target_port="ttyS0")
        self.assertEqual([p["port_name"] for p in r["serial_ports"]],
                         ["/dev/ttyS0"])
        self.assertEqual(r["serial_ports_count"], 1)
        self.assertEqual(r["target_port"], "ttyS0")
        missing = PortInspector.audit_all_ports(target_port="ttyS9999")
        self.assertEqual(missing["serial_ports"], [])
        self.assertEqual(missing["serial_ports_count"], 0)

    def test_service_buckets_sum_to_total(self):
        from windows_intelligence.system_introspection.service_inspector import (
            ServiceManagerInspector)
        states = ["RUNNING", "STOPPED", "ACTIVE_EXITED", "FAILED",
                  "START_PENDING", "STOP_PENDING", "ACTIVE_RELOADING",
                  "UNKNOWN"]
        fake = [{"service_name": f"s{i}.service", "state": s}
                for i, s in enumerate(states)]
        with mock.patch.object(ServiceManagerInspector,
                               "enumerate_services", return_value=fake):
            r = ServiceManagerInspector.audit_services()
        self.assertEqual(r["total_services_enumerated"], len(states))
        self.assertEqual(r["active_exited_services_count"], 1)
        self.assertEqual(r["transitional_services_count"], 3)
        self.assertEqual(r["other_services_count"], 1)
        bucket_sum = sum(r[k] for k in (
            "running_services_count", "stopped_services_count",
            "active_exited_services_count", "failed_services_count",
            "transitional_services_count", "other_services_count"))
        self.assertEqual(bucket_sum, r["total_services_enumerated"])

    def test_handle_count_inaccessible_is_none_not_zero(self):
        from windows_intelligence.process_intelligence.task_manager import (
            TaskManagerInspector)
        from windows_intelligence.process_intelligence.process_inventory import (
            ProcessInventory)
        fake = [{"process_id": 424242, "parent_process_id": 1,
                 "executable_name": "fake", "image_path": None,
                 "thread_count": 1, "state": "S", "session_id": 1}]
        real_listdir = os.listdir

        def denying_listdir(path):
            if str(path).endswith("/fd"):
                raise PermissionError(13, "Permission denied")
            return real_listdir(path)

        with mock.patch.object(ProcessInventory, "enumerate_processes",
                               return_value=[dict(fake[0])]), \
                mock.patch.object(TaskManagerInspector, "_linux_status",
                                  return_value={"VmRSS": "1024 kB",
                                                "VmSize": "2048 kB"}), \
                mock.patch("windows_intelligence.process_intelligence"
                           ".task_manager.os.listdir",
                           side_effect=denying_listdir):
            r = TaskManagerInspector.list_processes(sort_by="handles")
        proc = r["processes"][0]
        self.assertIsNone(proc["handle_count"])
        self.assertFalse(proc["handle_count_accessible"])

    def test_storage_placeholders_counted_apart_and_root_present(self):
        from windows_intelligence.system_introspection.device_inspector import (
            NativeDeviceInspector)
        r = NativeDeviceInspector.audit_storage_devices()
        if r.get("status") != "success":
            self.skipTest("storage audit unavailable")
        summary = r["summary"]
        placeholders = [d for d in r["physical_drives"]
                        if d.get("is_placeholder")]
        for d in placeholders:
            self.assertEqual(d["total_bytes"], 0)
        self.assertEqual(summary["placeholder_drives_count"],
                         len(placeholders))
        self.assertEqual(summary["total_physical_drives"],
                         len(r["physical_drives"]) - len(placeholders))
        # Root mount exists in /proc/mounts on any Linux host; it must be
        # reported even when its device is overlay/tmpfs, not /dev/*.
        mountpoints = [v["drive_letter"] for v in r["logical_volumes"]]
        self.assertIn("/", mountpoints)

    def test_driver_sample_truncation_declared(self):
        from windows_intelligence.system_introspection.driver_inspector import (
            KernelDriverInspector)
        r = KernelDriverInspector.audit_drivers()
        self.assertEqual(r["drivers_sample_truncated"],
                         r["total_drivers_loaded"] > len(r["drivers_sample"]))
        self.assertGreaterEqual(r["total_bound_devices"], 0)

    def test_sys_perf_declares_cpu_sample_window(self):
        from windows_intelligence.process_intelligence.task_manager import (
            TaskManagerInspector)
        r = TaskManagerInspector.get_system_performance()
        self.assertEqual(r["cpu_sample_interval_ms"], 50)


if __name__ == "__main__":
    unittest.main()
