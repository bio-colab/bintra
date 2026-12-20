"""Contract regressions for the public reporting boundaries."""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from analysis_orchestrator import BinaryTriageOrchestrator
from cli import _payload_signals_failure
from mcp_server import BintraMcpServer


class RecoveryTests(unittest.TestCase):
    def summary(self, **values):
        return BinaryTriageOrchestrator._synthesize_triage_summary(
            "sample", values, None, None, None, None, None
        )

    def test_zero(self):
        self.assertIn("Observed Shannon entropy: 0.00", self.summary(overall_entropy=0.0)["observed_facts"])

    def test_conflicting_aliases(self):
        result = self.summary(overall_entropy=0, shannon_entropy=7.8)
        self.assertIn("ENTROPY_SOURCE_CONFLICT", result["heuristic_indicators"])
        self.assertNotIn("bintra_deobfuscate_binary", result["recommended_next_steps"])
        self.assertFalse(result["observed_facts"])

    def test_compact_keeps_known_and_unknown(self):
        raw = {"items": [], "info": {}, "value": None, "zero": 0, "valid": False}
        self.assertEqual(BintraMcpServer._apply_token_diet("bintra_binary_diff", raw, {"compact": True}), raw)

    def test_nested_omissions(self):
        raw = {"a/b~": [[1, 2, 3], [4]]}
        view = BintraMcpServer._apply_token_diet("bintra_binary_diff", raw, {"max_list_items": 1})
        self.assertEqual(view["_a/b~_truncated"]["omitted"], 1)
        self.assertEqual(view["_nested_truncations"], [
            {"path": "/a~1b~0/0", "total": 3, "shown": 1, "omitted": 2}
        ])
        self.assertEqual(raw["a/b~"][0], [1, 2, 3])

    @patch.dict(os.environ, {"BINTRA_REPORT_VERSION": ""})
    def test_failure_parity(self):
        server = BintraMcpServer()
        for status in ("error", "failed", "access_denied", "timeout", "partial_success", "untrusted"):
            with self.subTest(status=status), patch.object(server, "dispatch_tool", return_value={"status": status}) as run:
                result = server.handle_tools_call({"name": "bintra_inspect_binary", "arguments": {"file_path": sys.executable}})
                run.assert_called_once()
                expected = status not in ("partial_success", "untrusted")
                self.assertEqual(result["isError"], expected)
                self.assertEqual(_payload_signals_failure(result["content"][0]["text"]), expected)
