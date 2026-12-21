# -*- coding: utf-8 -*-
"""MCP client guard regressions (proven live 2026-12-17, MCP audit).

- `--persistent call-tool --target pc` silently executed on the local
  VM (capabilities returned host_os=Linux, exit 0) while the caller
  believed the call ran on the Windows PC. The combination must be
  refused before any execution.
- `--persistent` with non-call-tool commands was silently ignored.
- The daemon retry set included bintra_registry_audit, which the
  server classifies as side-effect-capable; a silent retry after
  server death could repeat a mutation. WRITE/EXECUTE tools were
  already excluded.
- WRITE tools without --allow-write must be refused by the client
  before reaching the daemon/server.
"""
import importlib.util
import json
import os
import subprocess
import sys
import unittest

CLIENT_PATH = os.environ.get(
    "BINTRA_MCP_CLIENT",
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "..",
                 "custom-connectors", "custom.bintra", "bin", "client.py"),
)
CLIENT_PATH = os.path.normpath(CLIENT_PATH)


@unittest.skipUnless(os.path.exists(CLIENT_PATH),
                     "MCP client not present (VM workspace layout)")
class TestMcpClientGuards(unittest.TestCase):
    def run_client(self, *argv):
        return subprocess.run(
            [sys.executable, CLIENT_PATH, *argv],
            capture_output=True, text=True, timeout=30)

    def test_persistent_pc_is_refused_not_executed_locally(self):
        p = self.run_client("--persistent", "call-tool", "--target", "pc",
                            "--name", "bintra_list_capabilities",
                            "--arguments-json", "{}")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("--persistent is local-only", p.stdout)
        self.assertNotIn("host_os", p.stdout)

    def test_persistent_non_call_tool_is_refused(self):
        p = self.run_client("--persistent", "list-tools")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("--persistent is local-only", p.stdout)

    def test_write_guard_refuses_without_allow_write(self):
        for tool in ("bintra_patch_binary", "bintra_patch_weights"):
            p = self.run_client("--persistent", "call-tool",
                                "--name", tool, "--arguments-json", "{}")
            self.assertEqual(p.returncode, 1, (tool, p.stdout))
            self.assertIn("mutates data", p.stdout)

    def test_retryable_set_excludes_side_effect_and_write_execute(self):
        spec = importlib.util.spec_from_file_location("bintra_client",
                                                      CLIENT_PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(len(mod.ALLOWED_TOOLS), 51)
        self.assertNotIn("bintra_registry_audit", mod.RETRYABLE_TOOLS)
        self.assertTrue(mod.RETRYABLE_TOOLS.isdisjoint(mod.WRITE_TOOLS))
        self.assertTrue(mod.RETRYABLE_TOOLS.isdisjoint(mod.EXECUTE_TOOLS))
        self.assertIn("bintra_inspect_binary", mod.RETRYABLE_TOOLS)
        # Allowlist partition stays exact: 45 read/query + 4 execute + 2 write.
        self.assertEqual(len(mod.READ_TOOLS), 45)
        self.assertEqual(len(mod.EXECUTE_TOOLS), 4)
        self.assertEqual(len(mod.WRITE_TOOLS), 2)


if __name__ == "__main__":
    unittest.main()
