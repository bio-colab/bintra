# -*- coding: utf-8 -*-
"""Fix round B guards: MCP output de-duplication + daemon concurrency.

Ground truth proven live on this VM before the fix (2026-12-17):
- bintra_list_capabilities via daemon: 40,137 B total, of which the
  content text (19,064 B) duplicated structuredContent byte-for-byte;
  bintra_windows_env_audit: 5,024 B total, 2,208 B duplicated.
- Daemon serial: capabilities 0.10s alone, 4.04s when started 0.5s
  into a 4.5s scan_hybrid on the 216MB chrome-headless-shell binary.

Fixes: (1) a client declaring experimental
{"bintra/structuredContentOnly": true} in clientCapabilities gets a
short summary in `content` and the full payload once, in
structuredContent; clients that do not opt in (including every
in-repo consumer that parses content[0].text) keep the full copy.
(2) The daemon dispatches connections on a bounded thread pool to a
pool of MCP server processes, so a slow tool occupies one server
instead of blocking every later caller.
"""
import concurrent.futures
import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

LINUX = sys.platform.startswith("linux")
CLIENT = os.path.expanduser(
    "~/workspace/custom-connectors/custom.bintra/bin/client.py")
CHROME = os.path.expanduser(
    "~/workspace/tools/browsers/chrome-headless-shell/"
    "linux-159.0.8154.107/chrome-headless-shell-linux64/"
    "chrome-headless-shell")

STRUCTURED_ONLY_META = {
    "_meta": {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {
            "experimental": {"bintra/structuredContentOnly": True},
        },
    }
}


def _load_client_module():
    spec = importlib.util.spec_from_file_location("bintra_client_b", CLIENT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestStructuredOnlyNegotiation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mcp_server import BintraMcpServer
        cls.srv = BintraMcpServer()

    def _caps(self, extra=None):
        params = {"name": "bintra_list_capabilities",
                  "arguments": {"platform_filter": "all"}}
        params.update(extra or {})
        return self.srv.handle_tools_call(params)

    def test_legacy_client_keeps_full_content_copy(self):
        resp = self._caps()
        self.assertFalse(resp["isError"])
        # In-repo consumers parse content[0].text as the full result.
        self.assertEqual(json.loads(resp["content"][0]["text"]),
                         resp["structuredContent"])

    def test_opted_in_client_gets_summary_plus_structured(self):
        legacy = self._caps()
        resp = self._caps(STRUCTURED_ONLY_META)
        self.assertFalse(resp["isError"])
        self.assertEqual(resp["structuredContent"],
                         legacy["structuredContent"])
        summary = json.loads(resp["content"][0]["text"])
        self.assertEqual(summary["tool"], "bintra_list_capabilities")
        self.assertEqual(summary["status"], "ok")
        self.assertFalse(summary["isError"])
        legacy_bytes = len(json.dumps(legacy, ensure_ascii=False).encode())
        new_bytes = len(json.dumps(resp, ensure_ascii=False).encode())
        self.assertLess(len(resp["content"][0]["text"].encode()), 300)
        self.assertLess(new_bytes, legacy_bytes * 0.6,
                        (new_bytes, legacy_bytes))

    def test_error_summary_keeps_error_and_iserror(self):
        resp = self.srv.handle_tools_call({
            "name": "bintra_inspect_binary", "arguments": {},
            **STRUCTURED_ONLY_META})
        self.assertTrue(resp["isError"])
        self.assertIn("file_path", resp["structuredContent"]["error"])
        summary = json.loads(resp["content"][0]["text"])
        self.assertTrue(summary["isError"])
        self.assertIn("file_path", summary["error"])

    def test_env_force_and_no_false_opt_in(self):
        from mcp_server import BintraMcpServer
        self.assertFalse(BintraMcpServer._structured_only_requested({}))
        self.assertFalse(BintraMcpServer._structured_only_requested(
            {"_meta": {"io.modelcontextprotocol/clientCapabilities": {}}}))
        self.assertFalse(BintraMcpServer._structured_only_requested(
            {"_meta": {"io.modelcontextprotocol/clientCapabilities":
                       {"experimental":
                        {"bintra/structuredContentOnly": False}}}}))
        old = os.environ.get("BINTRA_MCP_STRUCTURED_ONLY")
        os.environ["BINTRA_MCP_STRUCTURED_ONLY"] = "1"
        try:
            self.assertTrue(
                BintraMcpServer._structured_only_requested({}))
        finally:
            if old is None:
                del os.environ["BINTRA_MCP_STRUCTURED_ONLY"]
            else:
                os.environ["BINTRA_MCP_STRUCTURED_ONLY"] = old


@unittest.skipUnless(LINUX and os.path.isfile(CLIENT),
                     "custom.bintra client not installed")
class TestServerPoolUnit(unittest.TestCase):
    def test_pool_hands_out_distinct_servers_and_bounds(self):
        mod = _load_client_module()
        made = []

        class Fake:
            def __init__(self, target, timeout):
                self.dead = False
                made.append(self)

            def alive(self):
                return not self.dead

            def close(self):
                self.dead = True

        mod.McpStdio = Fake
        pool = mod.ServerPool(2)
        a, b = pool.acquire(), pool.acquire()
        self.assertIsNot(a, b)
        got = []
        waiter = threading.Thread(target=lambda: got.append(pool.acquire()))
        waiter.start()
        waiter.join(0.3)
        self.assertTrue(waiter.is_alive(),
                        "third acquire must queue: pool is bounded")
        pool.release(a)
        waiter.join(5)
        self.assertEqual(got, [a])
        # A dead server is replaced on release, pool size preserved.
        b.dead = True
        pool.release(b)
        c = pool.acquire()
        self.assertIsNot(c, b)
        self.assertTrue(c.alive())
        self.assertEqual(len(made), 3)


@unittest.skipUnless(LINUX and os.path.isfile(CLIENT),
                     "custom.bintra client not installed")
class TestDaemonLive(unittest.TestCase):
    def _call(self, name, args, timeout=120):
        proc = subprocess.run(
            [sys.executable, CLIENT, "call-tool", "--persistent",
             "--name", name, "--arguments-json", json.dumps(args),
             "--timeout", str(timeout)],
            capture_output=True, text=True, timeout=timeout + 60)
        return proc

    def test_daemon_rechecks_allowlist_and_write_guard(self):
        mod = _load_client_module()
        # call_persistent bypasses the CLI-side checks, so these prove
        # the daemon itself re-checks (not trusted from the caller).
        res = mod.call_persistent("bintra_patch_binary", {}, False, 60)
        self.assertIn("allow_write", res.get("error", ""), res)
        res = mod.call_persistent("bintra_no_such_tool", {}, False, 60)
        self.assertIn("allowlist", res.get("error", ""), res)

    def test_iserror_exit_code_and_summary_through_daemon(self):
        proc = self._call("bintra_inspect_binary", {})
        self.assertEqual(proc.returncode, 1, proc.stdout[:300])
        resp = json.loads(proc.stdout)
        self.assertTrue(resp["isError"])
        self.assertIn("file_path", resp["structuredContent"]["error"])
        self.assertIn("file_path",
                      json.loads(resp["content"][0]["text"])["error"])

    def test_32_concurrent_mixed_calls_no_crosstalk(self):
        cmds = ["os_ver", "whoami_privs", "uptime", "mem_info",
                "disk_info", "sys_info", "proc_list", "service_list"] * 3
        jobs = [("catalog", c) for c in cmds] + \
               [("caps", None)] * 4 + [("env", None)] * 4
        self.assertEqual(len(jobs), 32)

        def run(job):
            kind, cid = job
            if kind == "catalog":
                proc = self._call("bintra_win_catalog_cmd",
                                  {"command_id": cid})
            elif kind == "caps":
                proc = self._call("bintra_list_capabilities",
                                  {"platform_filter": "all"})
            else:
                proc = self._call("bintra_windows_env_audit", {})
            resp = json.loads(proc.stdout)
            return kind, cid, proc.returncode, resp

        with concurrent.futures.ThreadPoolExecutor(32) as pool:
            results = list(pool.map(run, jobs))
        for kind, cid, rc, resp in results:
            self.assertEqual(rc, 0, (kind, cid, resp))
            self.assertFalse(resp.get("isError"), (kind, cid))
            structured = resp["structuredContent"]
            # De-duplicated on the wire through the daemon too.
            self.assertLess(len(resp["content"][0]["text"].encode()), 300,
                            (kind, cid))
            if kind == "catalog":
                self.assertEqual(structured.get("command_id"), cid,
                                 "cross-talk between parallel calls")
                self.assertEqual(structured.get("status"), "success", cid)
            elif kind == "caps":
                self.assertEqual(structured.get("status"), "ok")
                self.assertEqual(len(structured.get("tools", [])), 52)
            else:
                self.assertTrue(
                    {"os", "devices", "security"} <= set(structured),
                    structured.keys())

    @unittest.skipUnless(os.path.isfile(CHROME),
                         "chrome-headless-shell target not present")
    def test_slow_call_no_longer_blocks_fast_call(self):
        def timed(name, args):
            t = time.time()
            proc = self._call(name, args, timeout=180)
            return time.time() - t, proc.returncode

        fast_alone, rc = timed("bintra_list_capabilities",
                               {"platform_filter": "all"})
        self.assertEqual(rc, 0)
        slow_result = {}
        slow = threading.Thread(
            target=lambda: slow_result.update(
                slow=timed("bintra_scan_hybrid", {"file_path": CHROME})))
        slow.start()
        time.sleep(0.5)  # slow call is in flight on one pooled server
        fast_behind, rc = timed("bintra_list_capabilities",
                                {"platform_filter": "all"})
        slow.join(180)
        slow_total, slow_rc = slow_result["slow"]
        self.assertEqual((rc, slow_rc), (0, 0))
        # Before the fix the fast call waited out the slow one
        # (4.04s behind a 4.5s scan). It must now finish well before
        # the slow call does, close to its uncontended time.
        self.assertLess(fast_behind, slow_total / 2,
                        (fast_behind, slow_total, fast_alone))
        self.assertLess(fast_behind, fast_alone + 2.0,
                        (fast_behind, fast_alone))


if __name__ == "__main__":
    unittest.main()
