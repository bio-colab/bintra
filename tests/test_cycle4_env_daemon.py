# -*- coding: utf-8 -*-
"""Cycle 4 area C ground-truth guards: Linux catalog, file locks,
env listener auditing (TCP+UDP), MCP persistent-daemon concurrency.

Each test encodes a defect proven live on this VM before the fix:
- driver_list claimed supported=true while lsmod always failed
  (/proc/modules absent); 8/9 catalog commands were sane.
- POSIX lockf holder reported advisory_lock_held=False; a holder of a
  deleted+recreated inode was reported locking the new file; an
  in-process probe open/close destroyed the caller's own POSIX lock.
- Bound UDP socket invisible to net-conns/env_audit (TCP only), while
  TCP v4/v6 listener detection + owner resolution were correct.
- MCP daemon: 8 parallel calls correct, 16 parallel lost calls to
  uncaught BlockingIOError (backlog 8); silent client blocked forever.
"""
import concurrent.futures
try:
    import fcntl
except ImportError:  # Windows: POSIX-lock tests skip below
    fcntl = None
import importlib.util
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

LINUX = sys.platform.startswith("linux")


@unittest.skipUnless(LINUX, "Linux catalog")
class TestLinuxCatalogGroundTruth(unittest.TestCase):
    def test_every_catalog_command_supported_flag_matches_execution(self):
        from windows_intelligence.command_engine.command_catalog import CommandCatalog
        from windows_intelligence.command_engine.cmd_executor import CommandExecutor
        listed = {c["command_id"]: c
                  for c in CommandCatalog.list_available_commands()}
        self.assertEqual(set(listed), set(CommandCatalog.LINUX_CATALOG))
        for cid, spec in sorted(CommandCatalog.LINUX_CATALOG.items()):
            res = CommandExecutor.execute(cid)
            if listed[cid]["supported"]:
                self.assertEqual(res["status"], "success", (cid, res))
                self.assertEqual(res["exit_code"], 0, cid)
                self.assertTrue(res["data"]["raw_text"].strip(), cid)
            else:
                # Unsupported must be declared, with the missing
                # interface named -- never a raw nonzero exit and
                # never fabricated output.
                self.assertEqual(res["status"], "unsupported", (cid, res))
                if spec.requires_path and not os.path.exists(spec.requires_path):
                    self.assertIn(spec.requires_path, res["error"])
                else:
                    self.assertIn(spec.binary_name, res["error"])

    def test_catalog_output_matches_ground_truth(self):
        from windows_intelligence.command_engine.cmd_executor import CommandExecutor

        def raw(cid):
            res = CommandExecutor.execute(cid)
            self.assertEqual(res["status"], "success", (cid, res))
            return res["data"]["raw_text"]

        uname = raw("os_ver")
        self.assertIn(os.uname().sysname, uname)
        self.assertIn(os.uname().release, uname)
        self.assertIn(f"uid={os.getuid()}(", raw("whoami_privs"))
        self.assertIn(str(os.getpid()), raw("proc_list"))
        self.assertIn("load average", raw("uptime"))
        with open("/proc/meminfo", encoding="utf-8") as fh:
            mem_mb = int(next(l for l in fh
                              if l.startswith("MemTotal:")).split()[1]) // 1024
        self.assertIn("Mem:", raw("mem_info"))
        self.assertIn(str(mem_mb), raw("mem_info"))


@unittest.skipUnless(LINUX, "Linux file locks")
class TestFileLocksGroundTruth(unittest.TestCase):
    def setUp(self):
        from windows_intelligence.process_intelligence import FileUsageInspector
        self.inspector = FileUsageInspector
        fd, self.path = tempfile.mkstemp(prefix="bintra-c4-")
        os.write(fd, b"x" * 64)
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
            if p.stdout:
                p.stdout.close()
        if os.path.exists(self.path):
            os.remove(self.path)

    def _holder(self, code):
        p = subprocess.Popen(
            [sys.executable, "-c", code.format(path=self.path)],
            stdout=subprocess.PIPE, text=True)
        self.holders.append(p)
        self.assertTrue(p.stdout.readline().strip(), "holder not ready")
        return p

    def _pids(self, res):
        return [p["process_id"] for p in res["locking_processes"]]

    def test_flock_exclusive_holder_pid_and_detail(self):
        h = self._holder(
            "import fcntl,time; fh=open({path!r},'r+b');"
            "fcntl.flock(fh,fcntl.LOCK_EX); print('locked',flush=True);"
            "time.sleep(30)")
        res = self.inspector.inspect_file_locks(self.path)
        self.assertTrue(res["advisory_lock_held"], res)
        self.assertEqual(res["advisory_lock_detail"]["flock"], "exclusive")
        self.assertEqual(self._pids(res), [h.pid])

    def test_flock_shared_holder_distinguished(self):
        self._holder(
            "import fcntl,time; fh=open({path!r},'r+b');"
            "fcntl.flock(fh,fcntl.LOCK_SH); print('locked',flush=True);"
            "time.sleep(30)")
        res = self.inspector.inspect_file_locks(self.path)
        self.assertTrue(res["advisory_lock_held"], res)
        self.assertEqual(res["advisory_lock_detail"]["flock"], "shared")

    def test_posix_lockf_holder_not_false_negative(self):
        h = self._holder(
            "import fcntl,time; fh=open({path!r},'r+b');"
            "fcntl.lockf(fh,fcntl.LOCK_EX|fcntl.LOCK_NB);"
            "print('locked',flush=True); time.sleep(30)")
        res = self.inspector.inspect_file_locks(self.path)
        self.assertTrue(res["advisory_lock_held"], res)
        self.assertEqual(res["advisory_lock_detail"]["posix_ofd"], "exclusive")
        self.assertEqual(res["advisory_lock_detail"]["flock"], "none")
        self.assertEqual(self._pids(res), [h.pid])

    def test_deleted_recreated_inode_holder_not_reported(self):
        h = self._holder(
            "import time; fh=open({path!r},'r+b');"
            "print('open',flush=True); time.sleep(30)")
        os.remove(self.path)
        with open(self.path, "wb") as fh:
            fh.write(b"y" * 64)
        res = self.inspector.inspect_file_locks(self.path)
        self.assertNotIn(h.pid, self._pids(res), res)
        self.assertFalse(res["is_locked"], res)
        self.assertFalse(res["advisory_lock_held"], res)

    def test_self_posix_lock_survives_inspection(self):
        # POSIX locks drop when the owner closes ANY fd for the file;
        # inspection must neither destroy nor miss the caller's lock.
        fh = open(self.path, "r+b")
        try:
            fcntl.lockf(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            res = self.inspector.inspect_file_locks(self.path)
            self.assertTrue(res["advisory_lock_held"], res)
            self.assertIn(os.getpid(), self._pids(res))
            # A fresh contender process must still be blocked: the
            # inspection did not release our POSIX lock.
            probe = subprocess.run(
                [sys.executable, "-c",
                 "import fcntl,sys; fh=open(sys.argv[1],'r+b');\n"
                 "try:\n"
                 " fcntl.lockf(fh,fcntl.LOCK_EX|fcntl.LOCK_NB);"
                 " print('ACQUIRED')\n"
                 "except BlockingIOError:\n"
                 " print('BLOCKED')",
                 self.path],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(probe.stdout.strip(), "BLOCKED", probe)
        finally:
            fh.close()


@unittest.skipUnless(LINUX, "Linux network tables")
class TestUdpListenerGroundTruth(unittest.TestCase):
    def test_bound_udp_socket_visible_with_owner(self):
        from windows_intelligence.system_introspection.network_inspector import (
            NetworkHardwareInspector)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp.bind(("127.0.0.1", 0))
            port = udp.getsockname()[1]
            res = NetworkHardwareInspector.audit_tcp_connections(pid=os.getpid())
            hits = [c for c in res["connections"]
                    if c["local_port"] == port and c["protocol"] == "UDP"]
            self.assertEqual(len(hits), 1, res)
            self.assertEqual(hits[0]["state"], "UNCONN")
            self.assertEqual(hits[0]["pid"], os.getpid())
            self.assertGreaterEqual(res["udp_count"], 1)
        finally:
            udp.close()

    def test_env_audit_listener_classification_and_unknown_path(self):
        env_path = os.path.join(os.path.dirname(__file__), "..", "..",
                                "strategy", "env_audit.py")
        if not os.path.isfile(env_path):
            self.skipTest("strategy/env_audit.py not beside this checkout")
        spec = importlib.util.spec_from_file_location("env_audit_c4", env_path)
        env = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(env)
        conns = [
            {"protocol": "TCP", "state": "LISTEN", "local_ip": "127.0.0.1",
             "local_port": 9001, "pid": os.getpid()},
            {"protocol": "UDP", "state": "UNCONN", "local_ip": "127.0.0.1",
             "local_port": 9002, "pid": os.getpid()},
            {"protocol": "UDP", "state": "ESTABLISHED", "local_ip": "127.0.0.1",
             "local_port": 9003, "pid": os.getpid()},
            {"protocol": "UDP", "state": "UNCONN", "local_ip": "0.0.0.0",
             "local_port": 9004, "pid": None},
            {"protocol": "TCP", "state": "ESTABLISHED", "local_ip": "127.0.0.1",
             "local_port": 9005, "pid": os.getpid()},
        ]
        listeners = env._listeners_from_conns(conns)
        with open(f"/proc/{os.getpid()}/comm", encoding="utf-8") as fh:
            comm = fh.read().strip()
        self.assertIn(f"127.0.0.1:9001/{comm}", listeners)
        self.assertIn(f"udp:127.0.0.1:9002/{comm}", listeners)
        self.assertIn("udp:0.0.0.0:9004/unknown", listeners)
        self.assertEqual(len(listeners), 3, listeners)
        base = {"listeners": [], "unknown_listeners": [],
                "running_services": [], "drivers": [],
                "counts": {"listeners": 0}}
        snap = dict(base, listeners=listeners,
                    unknown_listeners=["udp:0.0.0.0:9004/unknown"],
                    counts={"listeners": 3})
        drift, new_unknown = env.diff_snapshots(base, snap)
        self.assertEqual(new_unknown, ["udp:0.0.0.0:9004/unknown"])
        self.assertIn("listeners", drift)


@unittest.skipUnless(LINUX, "persistent daemon is local-Linux")
class TestMcpDaemonConcurrency(unittest.TestCase):
    def test_16_parallel_persistent_calls_no_crosstalk(self):
        client = os.path.expanduser(
            "~/workspace/custom-connectors/custom.bintra/bin/client.py")
        if not os.path.isfile(client):
            self.skipTest("custom.bintra client not installed")
        cmds = ["os_ver", "whoami_privs", "uptime", "mem_info",
                "disk_info", "sys_info", "proc_list", "service_list"] * 2

        def call(cid):
            proc = subprocess.run(
                [sys.executable, client, "call-tool", "--persistent",
                 "--name", "bintra_win_catalog_cmd",
                 "--arguments-json", json.dumps({"command_id": cid}),
                 "--timeout", "90"],
                capture_output=True, text=True, timeout=120)
            try:
                structured = json.loads(proc.stdout).get("structuredContent") or {}
            except json.JSONDecodeError:
                structured = {}
            return cid, proc.returncode, structured.get("command_id"), \
                structured.get("status"), proc.stderr[:200]

        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            results = list(pool.map(call, cmds))
        for cid, rc, got, status, stderr in results:
            self.assertEqual(rc, 0, (cid, stderr))
            self.assertEqual(got, cid, "cross-talk between parallel calls")
            self.assertEqual(status, "success", cid)


if __name__ == "__main__":
    unittest.main()
