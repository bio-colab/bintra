# -*- coding: utf-8 -*-
"""Linux /proc paths for process intelligence (honest, read-only).

Covers enumeration, task-manager summary/list/details, module inventory,
VAD classification from real maps, memory scan finding a planted value in
a spawned child, and longitudinal profiling of a child. Windows paths are
untouched; everything here is skipUnless linux.
"""
import os
import subprocess
import sys
import time
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

PLANTED = 0xB17A2026


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux /proc paths")
class TestLinuxProcessIntelligence(unittest.TestCase):
    def _spawn_holder(self, code=None):
        code = code or (
            "import time, ctypes\n"
            f"buf = ctypes.create_string_buffer(4096)\n"
            f"ctypes.cast(buf, ctypes.POINTER(ctypes.c_uint32))[0] = {PLANTED}\n"
            "print(ctypes.addressof(buf), flush=True)\n"
            "time.sleep(60)\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self._kill, proc)
        return proc

    @staticmethod
    def _kill(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                stream.close()

    def test_enumeration_finds_own_pid(self):
        from windows_intelligence.process_intelligence import ProcessInventory
        procs = ProcessInventory.enumerate_processes(resolve_paths=True, max_processes=8192)
        self.assertTrue(procs)
        mine = [p for p in procs if p["process_id"] == os.getpid()]
        self.assertEqual(len(mine), 1)
        self.assertGreaterEqual(mine[0]["thread_count"], 1)
        self.assertTrue(mine[0]["image_path"])
        tree = ProcessInventory.get_process_tree()
        self.assertGreater(tree["total_processes"], 0)

    def test_task_manager_summary_and_list(self):
        from windows_intelligence.process_intelligence import TaskManagerInspector
        perf = TaskManagerInspector.get_system_performance()
        self.assertEqual(perf["status"], "success", perf)
        self.assertEqual(perf["audit_method"], "LINUX_PROC_MEMINFO_STAT_UPTIME")
        self.assertGreater(perf["memory"]["total_physical_gb"], 0)
        self.assertGreater(perf["memory"]["used_physical_gb"], 0)
        self.assertGreater(perf["uptime"]["uptime_seconds"], 0)
        self.assertGreater(perf["topology"]["total_processes"], 0)
        self.assertGreater(perf["topology"]["total_threads"], 0)

        listing = TaskManagerInspector.list_processes(limit=50, resolve_users=True)
        self.assertEqual(listing["status"], "success", listing)
        self.assertGreater(listing["total_processes"], 0)
        self.assertTrue(any(p["working_set_mb"] > 0 for p in listing["processes"]))

        details = TaskManagerInspector.get_process_details(os.getpid())
        self.assertEqual(details["status"], "success", details)
        self.assertGreater(details["memory"]["working_set_mb"], 0)
        self.assertGreater(details["loaded_modules_count"], 0)
        self.assertTrue(details["command_line"])

    def test_module_inventory_and_mitigations(self):
        from windows_intelligence.process_intelligence import ModuleInventory
        from windows_intelligence.system_introspection import ProcessMitigationInspector
        mods = ModuleInventory.get_modules_for_process(os.getpid())
        self.assertEqual(mods["status"], "success", mods)
        self.assertEqual(mods["audit_method"], "LINUX_PROC_MAPS")
        self.assertGreater(mods["modules_count"], 0)
        exe = os.path.basename(sys.executable)
        hosting = ModuleInventory.find_processes_hosting_module(exe)
        self.assertIn(hosting["status"], ("success", "partial_success"))
        self.assertTrue(any(h["process_id"] == os.getpid()
                            for h in hosting["hosting_processes"]))

        mit = ProcessMitigationInspector.inspect_process(pid=os.getpid())
        self.assertEqual(mit["status"], "success", mit)
        self.assertIn("dep", mit["mitigations"])
        self.assertIn("aslr", mit["mitigations"])
        self.assertFalse(mit["mitigations"]["cfg"]["enabled"])
        self.assertGreater(mit["memory"]["working_set_mb"], 0)

    def test_vad_maps_classify_known_mapping(self):
        from windows_intelligence.runtime_telemetry.virtual_memory_inspector import (
            VirtualMemoryInspector)
        child = self._spawn_holder()
        addr = int(child.stdout.readline().strip())
        snap = VirtualMemoryInspector.inspect_process(child.pid)
        self.assertFalse(snap.is_simulated)
        self.assertEqual(snap.audit_method, "LINUX_PROC_MAPS")
        self.assertGreater(len(snap.regions), 5)
        categories = {r.category for r in snap.regions}
        self.assertTrue(categories & {"HEAP", "STACK", "IMAGE_TEXT"})
        hit = snap.classify_address(addr)
        self.assertEqual(hit["status"], "COMMITTED", hit)
        self.assertTrue(hit["is_writable"])
        summary = snap.compute_summary()
        self.assertGreater(summary["commit_bytes"], 0)
        data = VirtualMemoryInspector.read_process_memory(child.pid, addr, 4)
        self.assertIsNotNone(data)
        self.assertEqual(int.from_bytes(data, "little"), PLANTED)

    def test_memory_scan_finds_planted_value(self):
        from windows_intelligence.runtime_telemetry.virtual_memory_inspector import (
            ProcessMemoryScanner)
        child = self._spawn_holder()
        addr = int(child.stdout.readline().strip())
        res = ProcessMemoryScanner.first_scan(
            child.pid, data_type="uint32", scan_type="EXACT_VALUE",
            value=PLANTED, writable_only=True, max_candidates=10000)
        self.assertNotEqual(res.get("status"), "not_applicable", res)
        self.assertGreater(res["total_candidates"], 0, res)
        addrs = [c["address_int"] for c in res["candidates_sample"]]
        # Planted address may be beyond the 50-candidate sample; verify via
        # session candidates instead.
        session = ProcessMemoryScanner.export_session(res["session_id"])
        all_addrs = [c["address_int"] for c in session["candidates"]]
        self.assertIn(addr, all_addrs)

    def test_profiler_samples_child(self):
        from windows_intelligence.process_intelligence import (
            ProcessLongitudinalProfiler)
        child = self._spawn_holder("import time; time.sleep(60)\n")
        time.sleep(0.3)
        sample = ProcessLongitudinalProfiler.sample_process(child.pid)
        self.assertIsNotNone(sample)
        self.assertGreater(sample["working_set_mb"], 0)
        self.assertGreater(sample["kernel_handles"], 0)
        report = ProcessLongitudinalProfiler.profile_pid_longitudinal(
            child.pid, samples_count=3, interval_seconds=0.05)
        self.assertEqual(report["status"], "ok", report)
        self.assertEqual(report["audit_method"], "LINUX_PROC_STATUS")
        self.assertEqual(report["total_samples"], 3)
        self.assertIn("behavior_classification", report)

    def test_dead_pid_errors_are_honest(self):
        from windows_intelligence.runtime_telemetry.virtual_memory_inspector import (
            VirtualMemoryInspector)
        from windows_intelligence.process_intelligence import TaskManagerInspector
        dead = 2 ** 22 + 12345
        while os.path.exists(f"/proc/{dead}"):
            dead += 1
        with self.assertRaises((ProcessLookupError, PermissionError)):
            VirtualMemoryInspector.inspect_process(dead)
        details = TaskManagerInspector.get_process_details(dead)
        self.assertEqual(details["status"], "error")


if __name__ == "__main__":
    unittest.main()
