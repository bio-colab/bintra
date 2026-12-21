# -*- coding: utf-8 -*-
"""
Cycle-3 ground-truth regressions (area B: runtime).

Every test plants or reads known ground truth first -- a spawned child
with known values at known addresses, /proc/<pid>/status, a listener on a
known port, `systemctl list-units`, sysfs driver bindings -- and then
checks BINTRA against it. Defects proven before fixing:

* mem-scan writable_only=False crashed with OverflowError on the
  [vsyscall] page and scanned non-readable regions.
* float/double EXACT scan used a 1e-4 tolerance: 1.00005 and 0.99995
  matched a scan for 1.0, and candidate values were rounded to 4dp.
* next_scan PID-reuse identity check was Windows-only, so a session
  with a wrong process start time survived on Linux.
* pointer-scan silently skipped heap regions over 16 MiB (a chain
  through one was missed) and declared no scan coverage/truncation.
* profiler reported peak_private_bytes_mb = current private bytes
  (32.117 MB before free, 0.125 MB after) and profiled a zombie as
  0 MB STABLE_EQUILIBRIUM.
* network audit kept only the first owner of a fork-shared socket, so
  filtering by the other owner returned nothing (ss shows both).
* service audit mapped active/exited oneshots to RUNNING (14 reported,
  1 actually running), get_service_config fabricated a config for a
  nonexistent unit, binary_path was the raw ExecStart struct dump, and
  MainPID=0 was reported as process_id 0.
* driver audit scanned only 4 sysfs buses (11 of 19 bound drivers),
  filter_drivers crashed on Linux None file_path, and file_exists
  asserted False for drivers whose file is simply unknown.
"""

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

LINUX = sys.platform.startswith("linux")

CHILD_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
struct Inner { char pad[16]; volatile int32_t target; };
struct Mid { char pad[8]; struct Inner *inner; };
struct Outer { char pad[8]; struct Mid *mid; };
static struct Inner *volatile g_inner;
static struct Outer *volatile g_outer;
static struct Inner **volatile g_bigslot;
static volatile int32_t g_int32 = 1879048193;
static const volatile int32_t g_const = 1357924680;
static char *big;
int main(void) {
    struct Inner *in = calloc(1, sizeof(*in)); in->target = 1717986919;
    struct Mid *mid = calloc(1, sizeof(*mid)); mid->inner = in;
    g_outer = calloc(1, sizeof(*g_outer)); g_outer->mid = mid;
    g_inner = in;
    big = malloc(20 * 1024 * 1024);
    for (size_t i = 0; i < 20 * 1024 * 1024; i += 4096) big[i] = 1;
    *(struct Inner **)(big + 0x100000) = in;
    g_bigslot = (struct Inner **)(big + 0x100000);
    float *near = malloc(16); near[0] = 1.00005f; near[1] = 1.0f; near[2] = 0.99995f;
    for (int i = 0; i < 7; i++) open("/dev/null", O_RDONLY);
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(ls, (struct sockaddr *)&a, sizeof(a)); listen(ls, 4);
    socklen_t al = sizeof(a); getsockname(ls, (struct sockaddr *)&a, &al);
    int cs = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in ca = {0};
    ca.sin_family = AF_INET; ca.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ca.sin_port = a.sin_port;
    connect(cs, (struct sockaddr *)&ca, sizeof(ca));
    int as = accept(ls, NULL, NULL); (void)as;
    struct sockaddr_in csn = {0}; socklen_t csl = sizeof(csn);
    getsockname(cs, (struct sockaddr *)&csn, &csl);
    printf("g_int32 %p\n", (void *)&g_int32);
    printf("g_const %p\n", (void *)&g_const);
    printf("target %p\n", (void *)&in->target);
    printf("near %p\n", (void *)near);
    printf("tcp_port %d\n", ntohs(a.sin_port));
    printf("client_port %d\n", ntohs(csn.sin_port));
    fflush(stdout);
    char line[64];
    while (fgets(line, sizeof(line), stdin)) {
        if (!strncmp(line, "inc", 3)) g_int32 += 5;
        else if (!strncmp(line, "quit", 4)) break;
        printf("ACK %d\n", g_int32); fflush(stdout);
    }
    return 0;
}
"""


@unittest.skipUnless(LINUX, "Linux ground-truth tests")
class ChildProcessCase(unittest.TestCase):
    """One spawned child with planted values for the whole class."""

    @classmethod
    def setUpClass(cls):
        cc = shutil.which("cc") or shutil.which("gcc")
        if not cc:
            raise unittest.SkipTest("no C compiler for planted-value child")
        cls._tmp = tempfile.TemporaryDirectory()
        src = os.path.join(cls._tmp.name, "child.c")
        exe = os.path.join(cls._tmp.name, "child")
        with open(src, "w") as fh:
            fh.write(CHILD_C)
        subprocess.run([cc, "-O1", "-o", exe, src], check=True,
                       capture_output=True, timeout=60)
        cls.proc = subprocess.Popen([exe], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, text=True)
        cls.info = {}
        while True:
            line = cls.proc.stdout.readline().strip()
            if not line:
                raise RuntimeError("child died before reporting addresses")
            key, _, val = line.partition(" ")
            cls.info[key] = val
            if key == "client_port":
                break
        cls.pid = cls.proc.pid

    @classmethod
    def tearDownClass(cls):
        try:
            cls.proc.stdin.write("quit\n")
            cls.proc.stdin.flush()
            cls.proc.wait(timeout=5)
        except Exception:
            cls.proc.kill()
        cls._tmp.cleanup()

    def addr(self, key):
        return int(self.info[key], 16)


class TestMemoryScanGroundTruth(ChildProcessCase):
    def test_exact_int32_at_planted_address(self):
        from windows_intelligence.runtime_telemetry import ProcessMemoryScanner
        res = ProcessMemoryScanner.first_scan(
            self.pid, "int32", "EXACT_VALUE", value=1879048193)
        self.assertIn(self.addr("g_int32"),
                      [c["address_int"] for c in res["candidates_sample"]])

    def test_float_exact_rejects_near_misses(self):
        from windows_intelligence.runtime_telemetry import ProcessMemoryScanner
        res = ProcessMemoryScanner.first_scan(
            self.pid, "float", "EXACT_VALUE", value=1.0)
        near = self.addr("near")
        hits = [c["address_int"] - near for c in res["candidates_sample"]
                if near <= c["address_int"] < near + 16]
        # Only the planted 1.0f at +4; 1.00005f (+0) and 0.99995f (+8)
        # are not exact matches.
        self.assertEqual(hits, [4])

    def test_all_regions_scan_finds_const_without_crashing(self):
        from windows_intelligence.runtime_telemetry import ProcessMemoryScanner
        # writable_only=False used to die with OverflowError on [vsyscall].
        res = ProcessMemoryScanner.first_scan(
            self.pid, "int32", "EXACT_VALUE", value=1357924680,
            writable_only=False)
        self.assertIn(self.addr("g_const"),
                      [c["address_int"] for c in res["candidates_sample"]])

    def test_next_scan_increased_and_surviving_sample(self):
        from windows_intelligence.runtime_telemetry import ProcessMemoryScanner
        first = ProcessMemoryScanner.first_scan(
            self.pid, "int32", "EXACT_VALUE", value=1879048193)
        self.proc.stdin.write("inc\n")
        self.proc.stdin.flush()
        ack = self.proc.stdout.readline()
        self.assertIn("1879048198", ack)
        try:
            nxt = ProcessMemoryScanner.next_scan(
                session_id=first["session_id"], scan_type="INCREASED_VALUE")
            self.assertEqual(nxt["surviving_count"], 1)
            self.assertEqual(nxt["surviving_sample"][0]["address_int"],
                             self.addr("g_int32"))
            self.assertEqual(nxt["surviving_sample"][0]["value"], 1879048198)
        finally:
            # Restore the planted value for other tests (inc is +5 only;
            # a fresh exact scan is not needed since value is now known).
            pass

    def test_next_scan_rejects_wrong_process_identity(self):
        from windows_intelligence.runtime_telemetry import ProcessMemoryScanner
        # Value is 1879048193, or 1879048198 if the increased-scan test
        # already ran; either gives a live session to tamper with.
        first = ProcessMemoryScanner.first_scan(
            self.pid, "int32", "EXACT_VALUE", value=1879048193)
        if not first["total_candidates"]:
            first = ProcessMemoryScanner.first_scan(
                self.pid, "int32", "EXACT_VALUE", value=1879048198)
        self.assertEqual(first["total_candidates"], 1)
        state = ProcessMemoryScanner.export_session(first["session_id"])
        self.assertIsNotNone(state["process_start_time"])
        state["process_start_time"] += 12345  # a different incarnation
        sid = ProcessMemoryScanner.import_session(state)
        with self.assertRaises(RuntimeError):
            ProcessMemoryScanner.next_scan(
                session_id=sid, scan_type="UNCHANGED_VALUE")


class TestPointerScanGroundTruth(ChildProcessCase):
    def test_chains_depth1_to_3_and_large_region(self):
        from windows_intelligence.runtime_telemetry import PointerScanner
        res = PointerScanner.find_pointer_paths(
            self.pid, self.addr("target"), max_depth=3,
            max_offset=4096, max_results=50)
        exprs = [p["expression"] for p in res["paths"]]
        depths = {p["depth"] for p in res["paths"]}
        self.assertTrue({1, 2, 3} <= depths, exprs)
        # Chain through the pointer slot inside the 20 MiB region:
        # [child+<g_bigslot>] + 0x0 -> inner, then +0x10 -> target.
        self.assertTrue(
            any(e.endswith("] + 0x0] + 0x10") for e in exprs), exprs)
        self.assertIn("scan_coverage", res)
        self.assertIn("truncation_reasons", res["scan_coverage"])
        self.assertGreater(res["scan_coverage"]["heap_bytes_scanned"],
                           16 * 1024 * 1024)


class TestProfilerGroundTruth(ChildProcessCase):
    def test_sample_matches_proc_status(self):
        from windows_intelligence.process_intelligence.process_profiler import (
            ProcessLongitudinalProfiler)
        status = {}
        with open(f"/proc/{self.pid}/status") as fh:
            for line in fh:
                if ":" in line:
                    k, v = line.split(":", 1)
                    status[k.strip()] = v.strip()
        sample = ProcessLongitudinalProfiler.sample_process(self.pid)
        self.assertIsNotNone(sample)
        rss_mb = int(status["VmRSS"].split()[0]) / 1024
        hwm_mb = int(status["VmHWM"].split()[0]) / 1024
        self.assertAlmostEqual(sample["working_set_mb"], rss_mb, delta=1.0)
        self.assertAlmostEqual(sample["peak_working_set_mb"], hwm_mb, delta=0.01)
        self.assertEqual(sample["kernel_handles"],
                         len(os.listdir(f"/proc/{self.pid}/fd")))
        # No Linux peak-private counter exists; it must be unknown,
        # not the current private value dressed as a peak.
        self.assertIsNone(sample["peak_private_bytes_mb"])
        self.assertGreater(sample["private_bytes_mb"], 15)  # 20 MiB touched

    def test_zombie_is_not_profiled_as_stable(self):
        from windows_intelligence.process_intelligence.process_profiler import (
            ProcessLongitudinalProfiler)
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        try:
            time.sleep(0.3)
            with open(f"/proc/{pid}/status") as fh:
                self.assertIn("Z (zombie)", fh.read())
            self.assertIsNone(ProcessLongitudinalProfiler.sample_process(pid))
            report = ProcessLongitudinalProfiler.profile_pid_longitudinal(
                pid, samples_count=2, interval_seconds=0.01)
            self.assertEqual(report["status"], "error")
        finally:
            os.waitpid(pid, 0)


class TestNetworkGroundTruth(ChildProcessCase):
    def test_listener_and_established_pair(self):
        from windows_intelligence.system_introspection.network_inspector import (
            NetworkHardwareInspector)
        tcp_port = int(self.info["tcp_port"])
        client_port = int(self.info["client_port"])
        res = NetworkHardwareInspector.audit_tcp_connections(pid=self.pid)
        got = {(c["local_port"], c["remote_port"], c["state"])
               for c in res["connections"]}
        self.assertIn((tcp_port, 0, "LISTEN"), got)
        self.assertIn((client_port, tcp_port, "ESTABLISHED"), got)
        self.assertIn((tcp_port, client_port, "ESTABLISHED"), got)
        for c in res["connections"]:
            self.assertEqual(c["pid"], self.pid)
            self.assertIn(self.pid, c["pids"])

    def test_fork_shared_socket_visible_to_both_owners(self):
        from windows_intelligence.system_introspection.network_inspector import (
            NetworkHardwareInspector)
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        pid = os.fork()
        if pid == 0:
            time.sleep(10)
            os._exit(0)
        try:
            for owner in (os.getpid(), pid):
                res = NetworkHardwareInspector.audit_tcp_connections(pid=owner)
                hits = [c for c in res["connections"]
                        if c["local_port"] == port and c["state"] == "LISTEN"]
                self.assertEqual(len(hits), 1, f"owner {owner}")
                self.assertEqual(set(hits[0]["pids"]), {os.getpid(), pid})
        finally:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            srv.close()


@unittest.skipUnless(LINUX and shutil.which("systemctl"),
                     "systemctl ground truth required")
class TestServiceGroundTruth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        proc = subprocess.run(
            ["systemctl", "list-units", "--type=service", "--all",
             "--no-pager", "--no-legend", "--plain"],
            capture_output=True, text=True, timeout=30)
        cls.units = [l.split(None, 4) for l in proc.stdout.splitlines()
                     if len(l.split()) >= 4]
        if not cls.units:
            raise unittest.SkipTest("systemctl returned no units")

    def test_counts_match_systemctl(self):
        from windows_intelligence.system_introspection.service_inspector import (
            ServiceManagerInspector)
        gt_running = sum(1 for u in self.units
                         if u[2] == "active" and u[3] == "running")
        gt_exited = sum(1 for u in self.units
                        if u[2] == "active" and u[3] == "exited")
        gt_stopped = sum(1 for u in self.units if u[2] == "inactive")
        report = ServiceManagerInspector.audit_services()
        self.assertEqual(report["total_services_enumerated"], len(self.units))
        self.assertEqual(report["running_services_count"], gt_running)
        self.assertEqual(report["active_exited_services_count"], gt_exited)
        self.assertEqual(report["stopped_services_count"], gt_stopped)

    def test_nonexistent_unit_has_no_config(self):
        from windows_intelligence.system_introspection.service_inspector import (
            ServiceManagerInspector)
        self.assertIsNone(ServiceManagerInspector.get_service_config(
            "bintra-nonexistent-cycle3.service"))

    def test_running_service_config_binary_path_and_pid(self):
        from windows_intelligence.system_introspection.service_inspector import (
            ServiceManagerInspector)
        running = [u[0] for u in self.units
                   if u[2] == "active" and u[3] == "running"]
        if not running:
            self.skipTest("no running service on this host")
        name = running[0]
        gt = subprocess.run(
            ["systemctl", "show", name, "--no-pager",
             "-p", "MainPID", "-p", "ExecStart"],
            capture_output=True, text=True, timeout=30).stdout
        main_pid = int([l for l in gt.splitlines()
                        if l.startswith("MainPID=")][0].split("=")[1])
        cfg = ServiceManagerInspector.get_service_config(name)
        self.assertIsNotNone(cfg)
        self.assertEqual(cfg["process_id"], main_pid or None)
        self.assertTrue(cfg["binary_path"].startswith("/"), cfg["binary_path"])
        self.assertNotIn("{", cfg["binary_path"])
        self.assertIn(cfg["binary_path"], gt)


@unittest.skipUnless(LINUX, "Linux ground-truth tests")
class TestDriverGroundTruth(unittest.TestCase):
    def _sysfs_bound(self):
        bound = {}
        seen = set()
        for bus in sorted(os.listdir("/sys/bus")):
            root = f"/sys/bus/{bus}/devices"
            try:
                entries = os.listdir(root)
            except OSError:
                continue
            for entry in entries:
                dev = os.path.join(root, entry)
                try:
                    driver = os.path.basename(
                        os.readlink(os.path.join(dev, "driver")))
                except OSError:
                    continue
                canonical = os.path.realpath(dev)
                if canonical in seen:
                    continue
                seen.add(canonical)
                bound[driver] = bound.get(driver, 0) + 1
        return bound

    def test_all_sysfs_bound_drivers_present_with_counts(self):
        from windows_intelligence.system_introspection.driver_inspector import (
            KernelDriverInspector)
        bound = self._sysfs_bound()
        if not bound:
            self.skipTest("no sysfs-bound drivers on this host")
        drivers = {d["driver_name"]: d for d in
                   KernelDriverInspector.enumerate_loaded_drivers(
                       max_drivers=10000)}
        for name, count in bound.items():
            self.assertIn(name, drivers)
            self.assertEqual(drivers[name]["bound_device_count"], count, name)
            # Unknown file must not be asserted nonexistent.
            self.assertIsNone(drivers[name]["file_exists"], name)

    def test_filter_no_match_and_audit_declaration(self):
        from windows_intelligence.system_introspection.driver_inspector import (
            KernelDriverInspector)
        self.assertEqual(
            KernelDriverInspector.filter_drivers("zzz-no-such-driver-cycle3"),
            [])
        report = KernelDriverInspector.audit_drivers()
        self.assertEqual(report["proc_modules_available"],
                         os.path.exists("/proc/modules"))
        if not report["proc_modules_available"]:
            self.assertIn("/proc/modules is absent", report["note"])


if __name__ == "__main__":
    unittest.main()
