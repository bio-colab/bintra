# -*- coding: utf-8 -*-
"""Linux /proc fd-scan path for FileUsageInspector.inspect_file_locks.

Mirrors the ROADMAP item 1 acceptance shape (0 -> 1 -> 2 -> 0 holders with
exact PID matching) for the Linux audit method. The Windows Restart Manager
criterion itself remains Windows-only.
"""
import os
import subprocess
import sys
import tempfile
import time
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux /proc fd scan")
class TestFileLocksLinux(unittest.TestCase):
    def setUp(self):
        from windows_intelligence.process_intelligence import FileUsageInspector
        self.inspector = FileUsageInspector
        fd, self.path = tempfile.mkstemp(prefix="bintra-held-")
        os.write(fd, b"x" * 4096)
        os.close(fd)
        self.holders = []

    def tearDown(self):
        for p in self.holders:
            p.terminate()
        for p in self.holders:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        if os.path.exists(self.path):
            os.remove(self.path)

    def _phase_pids(self):
        res = self.inspector.inspect_file_locks(self.path)
        self.assertEqual(res["status"], "success", res)
        self.assertEqual(res["audit_method"], "LINUX_PROC_FD_SCAN")
        self.assertIn("inaccessible_process_count", res)
        return res, sorted(p["process_id"] for p in res["locking_processes"])

    def _start_holder(self):
        p = subprocess.Popen(
            [sys.executable, "-c",
             f"import time; fh = open({self.path!r}, 'r+b'); time.sleep(60)"])
        self.holders.append(p)
        time.sleep(0.5)
        return p

    def test_holder_phases_0_1_2_0(self):
        res, pids = self._phase_pids()
        self.assertEqual(pids, [])
        self.assertFalse(res["is_locked"])

        h1 = self._start_holder()
        res, pids = self._phase_pids()
        self.assertEqual(pids, [h1.pid])
        self.assertTrue(res["is_locked"])
        self.assertIn("PROC_FD_HANDLE", res["usage_classifications"])
        self.assertFalse(res["usage_breakdown"]["has_restart_manager_handle"])

        h2 = self._start_holder()
        _, pids = self._phase_pids()
        self.assertEqual(pids, sorted([h1.pid, h2.pid]))

        for p in self.holders:
            p.terminate()
        for p in self.holders:
            p.wait(timeout=10)
        self.holders = []
        time.sleep(0.5)
        res, pids = self._phase_pids()
        self.assertEqual(pids, [])
        self.assertFalse(res["is_locked"])

    def test_missing_file_is_error_not_unlocked(self):
        res = self.inspector.inspect_file_locks(self.path + ".missing")
        self.assertEqual(res["status"], "error")

    def test_advisory_lock_reported_separately(self):
        import fcntl
        with open(self.path, "r+b") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            res, pids = self._phase_pids()
            self.assertIn(os.getpid(), pids)
            self.assertTrue(res["advisory_lock_held"])


if __name__ == "__main__":
    unittest.main()
