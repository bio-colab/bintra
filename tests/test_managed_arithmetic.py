"""Regression tests for the bounded, non-executing integer expression model."""
import hashlib
import contextlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from windows_intelligence.managed_arithmetic import _predict, compare_expressions, validate_inputs
from pe_deep_forensics import _parse_pe_layout, SemanticBinaryDiffer
from security import ExecutionGuard

READ = b"\x02\x16\x9a\x28" + struct.pack("<I", 1)
PRINT = b"\x28" + struct.pack("<I", 2) + b"\x2a"
METHODS = {1: (b"Int32", b"Parse", b"\x00\x01\x08\x0e"),
           2: (b"Console", b"WriteLine", b"\x00\x01\x01\x08")}
CSC = Path(os.environ.get("WINDIR", "C:/Windows")) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"


class ModelTests(unittest.TestCase):
    def test_int32_and_order(self):
        def evaluate(expression):
            return _predict(expression + PRINT, METHODS.get, [0, -7, 2147483647])
        self.assertEqual(evaluate(READ + b"\x17\x58"), [1, -6, -2147483648])
        self.assertEqual(evaluate(b"\x1f\xfc" + READ + b"\x59"), [-4, 3, 2147483645])
        self.assertEqual(evaluate(READ + READ + b"\x5a"), [0, 49, 1])
        self.assertEqual(evaluate(READ + b"\x65"), [0, 7, -2147483647])
        self.assertEqual(evaluate(READ + b"\x26\x16"), [0, 0, 0])
        self.assertEqual(evaluate(READ + b"\x20" + struct.pack("<i", 1000) + b"\x5a"), [0, -7000, -1000])

    def test_reject_ambiguous_or_unsupported(self):
        for code in (READ, PRINT, READ + b"\x2b\x00" + PRINT, READ + b"\x17\xd8" + PRINT,
                     READ + PRINT + b"\x00", READ + READ + PRINT, b"\x16" + PRINT,
                     READ + b"\x5a" + PRINT, READ + PRINT[:-1] + PRINT):
            with self.subTest(code=code), self.assertRaises(ValueError):
                _predict(code, METHODS.get, [1])
        with self.assertRaises(ValueError):
            _predict(READ + PRINT, lambda _: (b"Other", b"Parse", b"\x00\x01\x08\x0e"), [1])

    def test_inputs(self):
        for values in ([], [0] * 65, [True], [1.0], "123", [2**31], [-2**31-1]):
            with self.assertRaises(ValueError):
                validate_inputs(values)
        validate_inputs([-2**31, 2**31-1])

    def test_unknown_without_invented_outputs(self):
        for digest, expected in (("", "input_changed"), (hashlib.sha256(b"").hexdigest(), "unsupported")):
            result = compare_expressions([(b"", {"data_directories": []}, digest)] * 2, [1])
            self.assertEqual(result["status"], expected)
            self.assertNotIn("outputs", result)


@unittest.skipUnless(CSC.is_file(), "Requires local .NET Framework compiler")
class FixtureTests(unittest.TestCase):
    def test_static_model_and_metadata(self):
        with tempfile.TemporaryDirectory() as folder:
            def build(label, expression):
                source = Path(folder) / (label + ".cs")
                target = source.with_suffix(".exe")
                source.write_text("using System; class Sample { static void Main(string[] a) {"
                                  "Console.WriteLine(" + expression + "); }}", encoding="utf8")
                subprocess.run([str(CSC), "/nologo", "/optimize+", "/out:" + str(target), str(source)],
                               check=True, cwd=folder, capture_output=True, timeout=30)
                return str(target)

            a = build("Left", "int.Parse(a[0])*7-13")
            b = build("Right", "5-int.Parse(a[0])")
            other = build("Unknown", "Math.Abs(int.Parse(a[0]))")
            values = [-11, 0, 12]
            with ExecutionGuard.scoped_session(target_binary_path=a), patch("subprocess.Popen", side_effect=AssertionError):
                diff = SemanticBinaryDiffer().diff_pe_binaries
                self.assertNotIn("behavior", diff(a, b))
                result = diff(a, b, integer_inputs=values)
                self.assertEqual(result["behavior"]["outputs"], [[-90, -13, 71], [16, 5, -7]])
                self.assertFalse(result["behavioral_equivalence_established"])
                self.assertFalse(result["behavior"]["executed"])
                self.assertIsNone(result["pe_semantic_similarity"])
                self.assertEqual(diff(a, a, integer_inputs=values)["behavior"]["different_inputs"], [])
                self.assertNotIn("outputs", diff(a, other, integer_inputs=values)["behavior"])
            from bintra_cli.commands.forensics import cmd_diff_binaries
            from mcp_server import BintraMcpServer
            with patch.dict(os.environ, {"BINTRA_REPORT_VERSION": "1", "BINTRA_REPORT_GROUPS": "all"}):
                server = BintraMcpServer()
                args = {"baseline_path": a, "target_path": b, "integer_inputs": values}
                response = server.handle_tools_call({"name": "bintra_binary_diff", "arguments": args})
                self.assertFalse(response["isError"])
                argv = ["bintra", "diff-binaries", "--baseline", a, "--target", b, "--integer-inputs", "-11", "0", "12"]
                with patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()) as buf:
                    with ExecutionGuard.scoped_session(target_binary_path=a):
                        cmd_diff_binaries("diff-binaries")
                cli = json.loads(buf.getvalue())
                self.assertEqual(cli["data"]["behavior"], result["behavior"])
                self.assertEqual(cli["data"]["behavior"], response["structuredContent"]["data"]["behavior"])
                self.assertIn({"kind": "derived", "source": "static_cil_int32"}, cli["evidence"])
                for invalid in ({"integer_inputs": []}, {"integer_inputs": [False]}, {"mode": "ghidra_export"}):
                    error = server.handle_tools_call({"name": "bintra_binary_diff", "arguments": {**args, **invalid}})
                    self.assertTrue(error["isError"])
            # A lookalike method name with the right signature is not System.Int32.Parse.
            data = Path(a).read_bytes().replace(b"Parse\x00", b"Other\x00")
            image = (data, _parse_pe_layout(data), hashlib.sha256(data).hexdigest())
            self.assertEqual(compare_expressions([image, image], values)["status"], "unsupported")
