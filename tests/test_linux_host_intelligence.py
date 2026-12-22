# -*- coding: utf-8 -*-
"""Linux paths for the host-intelligence inspectors.

Each test asserts real data from this VM's /etc/os-release, /proc and /sys,
and that Windows-only semantics are reported unavailable, never invented.
"""
import os
import socket
import sys
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux host intelligence")
class TestLinuxHostIntelligence(unittest.TestCase):

    def test_os_profiler(self):
        from windows_intelligence.os_profiler import WindowsOSProfiler
        r = WindowsOSProfiler.profile("/bin/true")
        self.assertEqual(r["status"], "success")
        self.assertEqual(r["audit_method"], "LINUX_OS_RELEASE_AND_UNAME")
        self.assertFalse(r["kernel"]["is_windows"])
        self.assertTrue(r["kernel"]["kernel_release"])
        self.assertTrue(r["os_release"].get("name"))
        self.assertEqual(r["registry_info"], {})
        self.assertGreaterEqual(r["architecture"]["processor_count"], 1)
        self.assertFalse(r["process_wow64"]["is_wow64"])

    def test_graphics_inspector(self):
        from windows_intelligence.device_inspector import WindowsDeviceInspector
        r = WindowsDeviceInspector.audit()
        self.assertEqual(r["status"], "success")
        self.assertEqual(r["audit_method"], "LINUX_SYSFS_DRM_AND_PCI")
        self.assertIsInstance(r["graphics_adapters"], list)
        self.assertEqual(r["directx_runtimes"]["status"], "not_applicable")
        self.assertIn("vulkan_loader_present", r["linux_graphics_stack"])

    def test_security_inspector(self):
        from windows_intelligence.security_inspector import WindowsSecurityInspector
        r = WindowsSecurityInspector.audit("/bin/true")
        self.assertEqual(r["status"], "success")
        self.assertEqual(r["token_integrity"]["euid"], os.geteuid())
        self.assertEqual(r["is_elevated_admin"], os.geteuid() == 0)
        perms = r["directory_write_permissions"]
        self.assertEqual(perms["evaluation_type"], "POSIX_ACCESS_CHECK")
        self.assertEqual(perms["is_writable"], os.access("/bin", os.W_OK))

    def test_native_device_inspector(self):
        from windows_intelligence.system_introspection.device_inspector import (
            NativeDeviceInspector)
        devs = NativeDeviceInspector.enumerate_devices()
        self.assertGreater(len(devs), 0)
        self.assertTrue(all(d["device_instance_id"].startswith(("PCI:", "USB:"))
                            for d in devs))
        self.assertTrue(all(d["problem_name"] == "LINUX_NO_PROBLEM_SIGNAL"
                            for d in devs))
        health = NativeDeviceInspector.audit_hardware_health()
        self.assertEqual(health["status"], "success")
        self.assertEqual(health["audit_method"], "LINUX_SYSFS_PCI_USB")
        self.assertEqual(health["total_pnp_devices_enumerated"], len(devs))
        topo = NativeDeviceInspector.build_device_topology()
        self.assertEqual(topo["status"], "success")
        self.assertEqual(topo["total_nodes"], len(devs))
        storage = NativeDeviceInspector.audit_storage_devices()
        self.assertEqual(storage["status"], "success")
        self.assertEqual(storage["audit_method"],
                         "LINUX_SYSFS_BLOCK_AND_PROC_MOUNTS")
        self.assertFalse(storage["smart_health_analyzed"])
        self.assertGreater(storage["summary"]["total_physical_drives"], 0)

    def test_driver_inspector(self):
        from windows_intelligence.system_introspection.driver_inspector import (
            KernelDriverInspector)
        r = KernelDriverInspector.audit_drivers()
        self.assertEqual(r["status"], "success")
        self.assertEqual(r["audit_method"],
                         "LINUX_PROC_MODULES_AND_SYSFS_BINDINGS")
        self.assertGreater(r["total_drivers_loaded"], 0)
        for d in r["drivers_sample"]:
            self.assertIsNone(d["kernel_image_base"])
        first = r["drivers_sample"][0]["driver_name"]
        self.assertIsNotNone(KernelDriverInspector.find_driver(first))
        self.assertIsNone(KernelDriverInspector.find_driver("no-such-driver-xyz"))

    def test_service_inspector(self):
        from windows_intelligence.system_introspection.service_inspector import (
            ServiceManagerInspector)
        r = ServiceManagerInspector.audit_services()
        self.assertEqual(r["status"], "success")
        self.assertEqual(r["audit_method"], "LINUX_SYSTEMD")
        self.assertGreater(r["total_services_enumerated"], 0)
        self.assertEqual(
            r["running_services_count"] + r["stopped_services_count"]
            <= r["total_services_enumerated"], True)
        name = r["services_sample"][0]["service_name"]
        cfg = ServiceManagerInspector.get_service_config(name)
        if cfg is not None:  # systemctl present on this VM
            self.assertEqual(cfg["audit_method"], "LINUX_SYSTEMCTL_SHOW")
        self.assertIsNone(
            ServiceManagerInspector.get_service_config("bad;rm -rf /"))

    def test_port_inspector(self):
        from windows_intelligence.system_introspection.port_inspector import (
            PortInspector)
        r = PortInspector.audit_all_ports()
        self.assertEqual(r["status"], "success")
        self.assertEqual(r["audit_method"], "LINUX_SYSFS_TTY_AND_DEV")
        for p in r["serial_ports"]:
            self.assertTrue(p["port_name"].startswith("/dev/tty"))
            self.assertIn("device_node_exists", p)
        missing = PortInspector.inspect_comm_status("/dev/ttyS9999")
        self.assertFalse(missing["accessible"])
        self.assertEqual(missing["audit_method"], "LINUX_TERMIOS")

    def test_network_inspector(self):
        from windows_intelligence.system_introspection.network_inspector import (
            NetworkHardwareInspector)
        r = NetworkHardwareInspector.audit_network_adapters()
        self.assertEqual(r["status"], "success")
        self.assertEqual(r["audit_method"], "LINUX_SYSFS_NET_AND_IP_ADDR")
        names = [a["friendly_name"] for a in r["adapters"]]
        self.assertIn("lo", names)
        lo = next(a for a in r["adapters"] if a["friendly_name"] == "lo")
        self.assertTrue(any(a.startswith("127.0.0.1")
                            for a in lo["ipv4_addresses"]))

        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        try:
            port = srv.getsockname()[1]
            tcp = NetworkHardwareInspector.audit_tcp_connections()
            self.assertEqual(tcp["status"], "success")
            self.assertEqual(tcp["audit_method"], "LINUX_PROC_NET_TCP_UDP")
            mine = [c for c in tcp["connections"]
                    if c["local_port"] == port and c["state"] == "LISTEN"]
            self.assertEqual(len(mine), 1)
            self.assertEqual(mine[0]["pid"], os.getpid())
            filtered = NetworkHardwareInspector.audit_tcp_connections(
                pid=os.getpid())
            self.assertTrue(all(c["pid"] == os.getpid()
                                for c in filtered["connections"]))
        finally:
            srv.close()

        has_non_loopback = any(a["friendly_name"] != "lo" for a in r["adapters"])
        dossier = NetworkHardwareInspector.deep_dissect_network_device("ethernet")
        if has_non_loopback:
            self.assertEqual(dossier["status"], "PARTIAL")
            self.assertEqual(
                dossier["layers"]["layer_3_driver_registry"]["layer_status"],
                "UNAVAILABLE")
            self.assertEqual(
                dossier["layers"]["layer_2_ip_telemetry"]["layer_status"],
                "COMPLETE")
        else:
            self.assertEqual(dossier["status"], "error")
            self.assertEqual(dossier["dossier_completeness"], "TARGET_NOT_FOUND")


if __name__ == "__main__":
    unittest.main()
