import sys, unittest
sys.path.insert(0, "src")
from windows_intelligence.os_profiler import WindowsOSProfiler

class TestHostResources(unittest.TestCase):
    def test_resources_present_and_consistent(self):
        r = WindowsOSProfiler.get_resources()
        self.assertEqual(r["status"], "success")
        m = r["memory"]
        if sys.platform.startswith("linux"):
            self.assertEqual(m["audit_method"], "LINUX_PROC_MEMINFO")
            self.assertGreater(m["total_bytes"], 0)
            self.assertEqual(m["effective_bytes"],
                             m["total_bytes"] - m["balloon_bytes"])
            self.assertIn(m["pressure"], ("critical", "high", "normal"))
            self.assertTrue(r["disks"])
            for d in r["disks"]:
                self.assertGreater(d["total_bytes"], 0)
                self.assertLessEqual(d["free_bytes"], d["total_bytes"])
    def test_profile_includes_resources(self):
        if sys.platform.startswith("linux"):
            self.assertIn("resources", WindowsOSProfiler.profile())

if __name__ == "__main__":
    unittest.main()

class TestUnixSocketsAndHiddenVirtual(unittest.TestCase):
    def test_unix_sockets_visible(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("linux only")
        from windows_intelligence.system_introspection.network_inspector import NetworkHardwareInspector
        d = NetworkHardwareInspector.audit_tcp_connections()
        self.assertIn("unix_sockets", d)
        self.assertGreaterEqual(d["unix_socket_count"], d["unix_named_count"])
        self.assertEqual(d["unix_listening_count"],
                         sum(1 for u in d["unix_sockets"] if u["listening"])
                         if not d["unix_sockets_truncated"] else d["unix_listening_count"])
    def test_hidden_virtual_declared(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("linux only")
        from windows_intelligence.system_introspection.network_inspector import NetworkHardwareInspector
        d = NetworkHardwareInspector.audit_network_adapters(include_virtual=False)
        self.assertEqual(d["hidden_virtual_count"], len(d["hidden_virtual_adapters"]))
