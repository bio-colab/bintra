# -*- coding: utf-8 -*-
"""Linux paths for platform intelligence modules.

Each module returns honest Linux data (ELF DT_NEEDED, coredump/journal
sources, Linux telemetry audit, read-only command catalog, sysfs devices
and driver binding) instead of not_applicable. Windows paths are untouched.
"""
import os
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux platform paths")
class TestLinuxDependencyResolver(unittest.TestCase):
    def test_resolves_bin_true(self):
        from windows_intelligence.dependency_resolver import WindowsDependencyResolver
        res = WindowsDependencyResolver.audit_dependencies("/bin/true")
        self.assertEqual(res["status"], "success", res)
        self.assertEqual(res["audit_method"], "LINUX_ELF_DT_NEEDED")
        self.assertGreaterEqual(res["total_imported_dlls"], 1)
        self.assertEqual(res["missing_dlls_count"], 0, res["missing_dlls"])
        names = [d["imported_name"] for d in res["resolved_dlls"]]
        self.assertIn("libc.so.6", names)
        for dep in res["resolved_dlls"]:
            self.assertTrue(os.path.isfile(dep["located_path"]), dep)

    def test_resolves_venv_python(self):
        from windows_intelligence.dependency_resolver import WindowsDependencyResolver
        res = WindowsDependencyResolver.audit_dependencies(sys.executable)
        self.assertEqual(res["status"], "success", res)
        self.assertGreaterEqual(res["resolved_dlls_count"], 1)

    def test_missing_library_reported(self):
        from windows_intelligence.dependency_resolver import WindowsDependencyResolver
        res = WindowsDependencyResolver.audit_dependencies(
            "/bin/true", custom_imports={"libbintra-does-not-exist-123.so": []})
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["missing_dlls_count"], 1)
        self.assertEqual(res["verdict"], "DEPENDENCY_INTEGRITY_FAILURE")

    def test_non_elf_is_error(self):
        from windows_intelligence.dependency_resolver import WindowsDependencyResolver
        res = WindowsDependencyResolver.audit_dependencies(__file__)
        self.assertEqual(res["status"], "error")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux platform paths")
class TestLinuxCrashEvidence(unittest.TestCase):
    def test_sources_checked_and_no_invented_crashes(self):
        from windows_intelligence.crash_analyzer import WindowsCrashAnalyzer
        res = WindowsCrashAnalyzer.collect_crash_evidence("/bin/true")
        self.assertEqual(res["status"], "success", res)
        self.assertEqual(res["audit_method"], "LINUX_COREDUMP_JOURNAL")
        sources = {s["source"]: s for s in res["sources_checked"]}
        self.assertIn("systemd_coredumpctl", sources)
        self.assertIn("journald_systemd_coredump", sources)
        self.assertIn("kernel_core_pattern", sources)
        for src in sources.values():
            if not src["available"]:
                self.assertFalse(src["checked"], src)
        self.assertEqual(res["coredumps_found"], len(res["coredumps"]))
        self.assertEqual(res["wer_reports"], [])


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux platform paths")
class TestLinuxTelemetryAudit(unittest.TestCase):
    def test_audit_reports_sources_not_etw(self):
        from windows_intelligence.runtime_telemetry.etw_controller import EtwController
        res = EtwController.audit_telemetry_system()
        self.assertEqual(res["status"], "success", res)
        self.assertEqual(res["audit_method"], "LINUX_TELEMETRY_AUDIT")
        self.assertFalse(res["is_windows"])
        names = [s["source"] for s in res["sources"]]
        self.assertIn("journald", names)
        self.assertIn("tracefs_ftrace", names)
        self.assertIn("perf", names)

    def test_capture_is_explicitly_unsupported(self):
        from windows_intelligence.runtime_telemetry.etw_controller import EtwController
        res = EtwController.capture_bounded_session()
        self.assertEqual(res["status"], "unsupported")
        self.assertIn("safe_alternatives", res)

    def test_provider_enumeration_shape(self):
        from windows_intelligence.runtime_telemetry.etw_controller import EtwController
        res = EtwController.enumerate_registered_providers(limit=5)
        self.assertEqual(res["status"], "success")
        self.assertIn("tracefs_events_readable", res)
        self.assertLessEqual(len(res["providers"]), 5)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux platform paths")
class TestLinuxCommandCatalog(unittest.TestCase):
    def test_catalog_commands_run(self):
        from windows_intelligence.command_engine.cmd_executor import CommandExecutor
        for cid in ("os_ver", "whoami_privs", "uptime", "mem_info"):
            res = CommandExecutor.execute(cid)
            self.assertEqual(res["status"], "success", (cid, res))
            self.assertEqual(res["audit_method"], "LINUX_COMMAND_CATALOG")
            self.assertTrue(res["data"]["raw_text"].strip(), cid)

    def test_windows_only_command_unsupported(self):
        from windows_intelligence.command_engine.cmd_executor import CommandExecutor
        res = CommandExecutor.execute("boot_cfg")
        self.assertEqual(res["status"], "unsupported")

    def test_unwhitelisted_flag_rejected(self):
        from windows_intelligence.command_engine.cmd_executor import CommandExecutor
        res = CommandExecutor.execute("os_ver", extra_flags=("--evil",))
        self.assertEqual(res["status"], "error")

    def test_catalog_lists_linux_commands(self):
        from windows_intelligence.command_engine.command_catalog import CommandCatalog
        cmds = CommandCatalog.list_available_commands()
        self.assertTrue(cmds)
        self.assertTrue(all(c["platform"] == "linux" for c in cmds))
        self.assertIn("os_ver", [c["command_id"] for c in cmds])


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux platform paths")
class TestLinuxDevices(unittest.TestCase):
    def test_classes_and_devices_nonempty(self):
        from windows_intelligence.device_intelligence.device_manager import DeviceManagerInspector
        classes = DeviceManagerInspector.get_device_classes()
        self.assertEqual(classes["status"], "success", classes)
        self.assertGreater(classes["total_devices"], 0)
        self.assertGreater(classes["total_classes"], 0)
        listing = DeviceManagerInspector.list_devices(limit=10)
        self.assertEqual(listing["status"], "success")
        self.assertGreater(listing["matched_count"], 0)
        self.assertLessEqual(len(listing["devices"]), 10)

    def test_search_and_details(self):
        from windows_intelligence.device_intelligence.device_manager import DeviceManagerInspector
        listing = DeviceManagerInspector.list_devices(limit=1)
        name = listing["devices"][0]["name"]
        found = DeviceManagerInspector.search_devices(name)
        self.assertEqual(found["status"], "success")
        self.assertGreaterEqual(found["matched_count"], 1)
        details = DeviceManagerInspector.get_device_details(name)
        self.assertEqual(details["status"], "success", details)
        self.assertIn("driver", details["device"])

    def test_driver_bindings(self):
        from windows_intelligence.device_intelligence.driver_matcher import DriverMatcher
        res = DriverMatcher.audit_device_driver_bindings(max_devices=1000)
        self.assertEqual(res["status"], "success", res)
        self.assertGreater(res["devices_audited"], 0)
        bound = [r for r in res["device_reports"]
                 if r["driver_binding"]["active_service"]]
        self.assertGreater(len(bound), 0, "expected some sysfs driver bindings")
        for r in bound:
            self.assertEqual(r["driver_binding"]["match_status"], "MATCHED_LINUX_DRIVER")
            self.assertIn("NOT_WINDOWS_RANK", r["driver_binding"]["rank_basis"])


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux PE import audit")
class TestPeImportsOnLinux(unittest.TestCase):
    def test_pe_import_table_read_honestly(self):
        import struct as st
        # Minimal PE32+ with one section and an import descriptor naming
        # KERNEL32.dll, built byte by byte as ground truth.
        data = bytearray(0x400)
        data[0:2] = b"MZ"
        st.pack_into("<I", data, 0x3C, 0x80)
        data[0x80:0x84] = b"PE\0\0"
        st.pack_into("<H", data, 0x80 + 6, 1)      # sections
        st.pack_into("<H", data, 0x80 + 20, 240)   # optional header size
        opt = 0x80 + 24
        st.pack_into("<H", data, opt, 0x20B)
        st.pack_into("<II", data, opt + 112 + 8, 0x1000, 40)  # import dir
        sec = opt + 240
        data[sec:sec + 5] = b".idata"[:5]
        st.pack_into("<IIII", data, sec + 8, 0x200, 0x1000, 0x200, 0x200)
        st.pack_into("<IIIII", data, 0x200, 0, 0, 0, 0x1040, 0)
        data[0x240:0x240 + 13] = b"KERNEL32.dll\0"
        fd, path = tempfile.mkstemp(suffix=".exe")
        os.write(fd, bytes(data)); os.close(fd)
        self.addCleanup(os.remove, path)
        from windows_intelligence.dependency_resolver import WindowsDependencyResolver
        res = WindowsDependencyResolver._audit_dependencies_linux(path)
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["audit_method"], "LINUX_PE_IMPORT_TABLE")
        self.assertEqual([m["imported_name"] for m in res["missing_dlls"]],
                         ["KERNEL32.dll"])
