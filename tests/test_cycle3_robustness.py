# -*- coding: utf-8 -*-
"""Cycle-3 (phase 4) robustness regressions.

Each test guards a defect proven against ground truth on 2026-12-17:
1. Malformed PE/ELF degraded silently: PE inspect had no parse_warnings
   and sections_truncated only meant ">96 cap" (truncated PE: 2/10
   sections, truncated=False, triage inspection stage "ok"); ELF
   e_phnum=0xFFFF (PN_XNUM) resolving to 0 dropped all segments and
   DT_NEEDED with no warning and triage "ok".
2. resolve-deps (Linux) verdict HEALTHY / 0 dependencies when the
   dependency table was unreadable (truncated ELF/PE, huge optional
   header, unmapped import directory) -- the intact files declare
   libc.so.6 / KERNEL32.dll+msvcrt.dll.
3. MCP persistent daemon never recovered when its bintra-mcp server
   child was killed ("Broken pipe" forever, zombie child), and a stale
   socket file made auto-restart race the bind and traceback.
4. env_audit listener ids were "ip:port:port/unknown" (owner pid
   ignored), name-only diff was blind to count drift because service/
   driver names come from bounded samples, and a failed audit source
   could collapse into a "clean" verdict.
"""
import importlib.util
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


def _elf_with_needed():
    """Minimal ELF64: PT_LOAD + PT_DYNAMIC with DT_NEEDED libc.so.6."""
    dyn_off, strtab_off = 64 + 2 * 56, 64 + 2 * 56 + 4 * 16
    strtab = b"\x00libc.so.6\x00"
    total = strtab_off + len(strtab)
    elf = bytearray(total)
    elf[0:4] = b"\x7fELF"
    elf[4], elf[5], elf[6] = 2, 1, 1  # 64-bit, little, version
    struct.pack_into("<HHIQQQIHHHHHH", elf, 16,
                     3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    # PT_LOAD covering whole file at vaddr 0
    struct.pack_into("<IIQQQQQQ", elf, 64, 1, 5, 0, 0, 0, total, total, 0x1000)
    # PT_DYNAMIC
    struct.pack_into("<IIQQQQQQ", elf, 64 + 56,
                     2, 4, dyn_off, dyn_off, dyn_off, 4 * 16, 4 * 16, 8)
    struct.pack_into("<qQ", elf, dyn_off, 1, 1)            # DT_NEEDED
    struct.pack_into("<qQ", elf, dyn_off + 16, 5, strtab_off)  # DT_STRTAB
    struct.pack_into("<qQ", elf, dyn_off + 32, 10, len(strtab))  # DT_STRSZ
    struct.pack_into("<qQ", elf, dyn_off + 48, 0, 0)       # DT_NULL
    elf[strtab_off:strtab_off + len(strtab)] = strtab
    return bytes(elf)


def _pe_with_import():
    """Minimal PE32+: one section, import descriptor naming KERNEL32.dll."""
    pe = bytearray(0x400)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = 0x80 + 24
    struct.pack_into("<H", pe, opt, 0x20B)
    struct.pack_into("<I", pe, opt + 108, 16)              # NumberOfRvaAndSizes
    struct.pack_into("<II", pe, opt + 112 + 8, 0x1000, 40)  # ImportTable
    sec_off = opt + 0xF0
    pe[sec_off:sec_off + 5] = b".text"
    struct.pack_into("<IIII", pe, sec_off + 8, 0x200, 0x1000, 0x200, 0x200)
    # import descriptor at file 0x200 (RVA 0x1000), name RVA 0x1020
    struct.pack_into("<IIIII", pe, 0x200, 0, 0, 0, 0x1020, 0)
    pe[0x220:0x220 + 13] = b"KERNEL32.dll\x00"
    return bytes(pe)


class _TmpMixin:
    def _write(self, data, suffix=".bin"):
        f = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
        f.write(data)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def _inspect(self, data):
        from binary_neural_engine import BinaryFormatInspector
        return BinaryFormatInspector.inspect(self._write(data))

    def _resolve(self, data):
        from windows_intelligence.dependency_resolver import (
            WindowsDependencyResolver)
        return WindowsDependencyResolver.audit_dependencies(
            self._write(data))


@unittest.skipUnless(sys.platform.startswith("linux"),
                     "Linux dependency path")
class TestResolveDepsHonesty(_TmpMixin, unittest.TestCase):
    def test_intact_elf_and_pe_declare_dependencies(self):
        elf = self._resolve(_elf_with_needed())
        self.assertEqual(elf["verdict"], "HEALTHY")
        self.assertEqual(elf["total_imported_dlls"], 1)
        pe = self._resolve(_pe_with_import())
        self.assertEqual(pe["total_imported_dlls"], 1)
        self.assertEqual(pe["missing_dlls"][0]["imported_name"],
                         "KERNEL32.dll")

    def test_truncated_elf_is_unreadable_not_healthy(self):
        res = self._resolve(_elf_with_needed()[:64])
        self.assertEqual(res["status"], "partial_success")
        self.assertEqual(res["verdict"], "DEPENDENCY_TABLE_UNREADABLE")
        self.assertTrue(res["parse_warnings"])

    def test_elf_pn_xnum_zero_is_unreadable_not_healthy(self):
        elf = bytearray(_elf_with_needed())
        struct.pack_into("<H", elf, 56, 0xFFFF)  # e_phnum escape, sh_info=0
        res = self._resolve(bytes(elf))
        self.assertEqual(res["verdict"], "DEPENDENCY_TABLE_UNREADABLE")
        self.assertTrue(res["parse_warnings"])

    def test_elf_huge_phoff_is_unreadable_not_healthy(self):
        elf = bytearray(_elf_with_needed())
        struct.pack_into("<Q", elf, 32, 0xFFFFFFFFFFFF)
        res = self._resolve(bytes(elf))
        self.assertEqual(res["verdict"], "DEPENDENCY_TABLE_UNREADABLE")

    def test_pe_huge_optional_header_is_unreadable_not_healthy(self):
        pe = bytearray(_pe_with_import())
        struct.pack_into("<H", pe, 0x80 + 20, 0xFFFF)
        res = self._resolve(bytes(pe))
        self.assertEqual(res["status"], "partial_success")
        self.assertEqual(res["verdict"], "DEPENDENCY_TABLE_UNREADABLE")
        self.assertTrue(res["parse_warnings"])

    def test_pe_truncated_section_table_is_unreadable(self):
        res = self._resolve(_pe_with_import()[:0x1A0])
        self.assertEqual(res["verdict"], "DEPENDENCY_TABLE_UNREADABLE")


class TestInspectMalformed(_TmpMixin, unittest.TestCase):
    def test_pe_truncated_sections_declared(self):
        res = self._inspect(_pe_with_import()[:0x1A0])
        self.assertEqual(res["sections_count"], 1)
        self.assertEqual(len(res["sections"]), 0)
        self.assertTrue(res["sections_truncated"])
        self.assertTrue(res["parse_warnings"])

    def test_pe_huge_optional_header_declared(self):
        pe = bytearray(_pe_with_import())
        struct.pack_into("<H", pe, 0x80 + 20, 0xFFFF)
        res = self._inspect(bytes(pe))
        self.assertTrue(res["sections_truncated"])
        self.assertTrue(any("optional header" in w
                            for w in res["parse_warnings"]))

    def test_pe_section_raw_range_beyond_eof_declared(self):
        pe = bytearray(_pe_with_import())
        sec_off = 0x80 + 24 + 0xF0
        struct.pack_into("<I", pe, sec_off + 16, 0xFFFFFFFF)  # raw_size
        struct.pack_into("<I", pe, sec_off + 20, 0xFFFFFFF0)  # raw_ptr
        res = self._inspect(bytes(pe))
        self.assertTrue(any("raw range" in w
                            for w in res["parse_warnings"]))

    def test_elf_pn_xnum_zero_declared(self):
        elf = bytearray(_elf_with_needed())
        struct.pack_into("<H", elf, 56, 0xFFFF)
        res = self._inspect(bytes(elf))
        self.assertTrue(any("program header count is 0" in w
                            for w in res["parse_warnings"]))

    def test_intact_files_have_no_parse_warnings(self):
        # synthetic ELF is sectionless by construction
        self.assertEqual(self._inspect(_elf_with_needed())
                         ["parse_warnings"], ["no section header table"])
        self.assertEqual(self._inspect(_pe_with_import())
                         ["parse_warnings"], [])

    def test_truncation_and_magic_matrix_never_raises(self):
        for blob in (_elf_with_needed(), _pe_with_import()):
            for cut in (0, 1, 3, 4, 16, 40, 52, 64, 100):
                res = self._inspect(blob[:cut])
                self.assertIn("format", res)
            flipped = bytearray(blob)
            flipped[0] = 0
            self.assertIn("format", self._inspect(bytes(flipped)))


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestDaemonResilience(unittest.TestCase):
    CLIENT = os.path.expanduser(
        "~/workspace/custom-connectors/custom.bintra/bin/client.py")

    @unittest.skipUnless(os.path.exists(CLIENT), "client.py not present")
    def test_dead_server_restarted_and_read_retried(self):
        client = _load_module("bintra_client_cycle3", self.CLIENT)
        instances = []

        class FakeMcp:
            def __init__(self, target, timeout):
                self.dead = False
                instances.append(self)

            def alive(self):
                return not self.dead

            def close(self):
                self.dead = True

            def request(self, method, params=None):
                if not getattr(FakeMcp, "_died_once", False):
                    FakeMcp._died_once = True
                    self.dead = True  # server died mid-call
                    raise RuntimeError("server closed stdout")
                return {"content": [{"type": "text", "text": "ok"}]}

        tmp = tempfile.mkdtemp()
        sock_path = os.path.join(tmp, "daemon.sock")
        orig_sock, orig_mcp = client.SOCK_PATH, client.McpStdio
        client.SOCK_PATH, client.McpStdio = sock_path, FakeMcp
        t = threading.Thread(target=client.serve_daemon, daemon=True)
        try:
            t.start()
            for _ in range(100):
                if os.path.exists(sock_path):
                    break
                time.sleep(0.05)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(10)
                s.connect(sock_path)
                s.sendall((json.dumps({
                    "name": "bintra_list_capabilities",
                    "arguments": {}, "allow_write": False}) + "\n").encode())
                data = b""
                while not data.endswith(b"\n"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            res = json.loads(data)
            self.assertNotIn("error", res)
            # Pool of POOL_SIZE servers + exactly one restart for the
            # server that died mid-call (fix round B pool semantics).
            self.assertEqual(len(instances), client.POOL_SIZE + 1)
        finally:
            client.SOCK_PATH, client.McpStdio = orig_sock, orig_mcp


class TestEnvAuditDiff(unittest.TestCase):
    ENV_AUDIT = os.path.expanduser(
        "~/workspace/projects/bintra/strategy/env_audit.py")

    @unittest.skipUnless(os.path.exists(ENV_AUDIT), "env_audit.py absent")
    def setUp(self):
        self.mod = _load_module("env_audit_cycle3", self.ENV_AUDIT)
        self.base = {
            "listeners": [], "unknown_listeners": [],
            "running_services": [], "drivers": ["a", "b"],
            "counts": {"listeners": 0, "running_services": 14,
                       "services_total": 90, "drivers": 11},
        }

    def test_count_only_drift_detected(self):
        snap = json.loads(json.dumps(self.base))
        snap["counts"]["running_services"] = 1
        snap["counts"]["drivers"] = 19
        drift, new_unknown = self.mod.diff_snapshots(self.base, snap)
        self.assertIn("counts", drift)
        self.assertEqual(drift["counts"]["running_services"],
                         {"baseline": 14, "current": 1})
        self.assertEqual(new_unknown, [])

    def test_baselined_unknown_listener_does_not_force_drift(self):
        base = json.loads(json.dumps(self.base))
        base["listeners"] = ["127.0.0.1:9/unknown"]
        base["unknown_listeners"] = ["127.0.0.1:9/unknown"]
        base["counts"]["listeners"] = 1
        snap = json.loads(json.dumps(base))
        drift, new_unknown = self.mod.diff_snapshots(base, snap)
        self.assertEqual(drift, {})
        self.assertEqual(new_unknown, [])

    def test_new_unknown_listener_flagged(self):
        snap = json.loads(json.dumps(self.base))
        snap["listeners"] = ["127.0.0.1:9/unknown"]
        snap["unknown_listeners"] = ["127.0.0.1:9/unknown"]
        snap["counts"]["listeners"] = 1
        _drift, new_unknown = self.mod.diff_snapshots(self.base, snap)
        self.assertEqual(new_unknown, ["127.0.0.1:9/unknown"])

    def test_listener_id_single_port_and_owner_from_pid(self):
        conn = {"local_address": "127.0.0.1:18741", "local_ip": "127.0.0.1",
                "local_port": 18741, "pid": os.getpid()}
        lid = self.mod._listener_id(conn)
        self.assertTrue(lid.startswith("127.0.0.1:18741/"))
        self.assertNotIn("18741:18741", lid)
        self.assertFalse(lid.endswith("/unknown"))


if __name__ == "__main__":
    unittest.main()
