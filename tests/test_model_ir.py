import sys, unittest
sys.path.insert(0, "src")
from model_ir import encode, envelope
class TestModelIR(unittest.TestCase):
    def test_status_collapse(self):
        self.assertEqual(encode({"status": "success"}), {"s": 0})
        self.assertEqual(encode({"status": "not_applicable"}), {"s": 2})
        self.assertEqual(encode({"status": "weird"})["s_raw"], "weird")
    def test_prose_dropped_evidence_kept(self):
        d = encode({"description": "human", "note": "x", "value": 3,
                    "nested": {"message": "y", "count": 2}, "empty": None})
        self.assertEqual(d, {"value": 3, "nested": {"count": 2}})
    def test_envelope(self):
        self.assertEqual(envelope({"status": "ok"})["v"], 1)

class TestElfSymbols(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux ELF toolchain")
    def test_exports_imports_interposition(self):
        import os, shutil, subprocess, tempfile
        if not shutil.which("gcc"):
            self.skipTest("gcc unavailable")
        src = '#define _GNU_SOURCE\n#include <dlfcn.h>\nint open(const char*p,int f,...){return -1;}\n'
        with tempfile.TemporaryDirectory() as td:
            c = os.path.join(td, "h.c"); so = os.path.join(td, "h.so")
            with open(c, "w") as stream:
                stream.write(src)
            subprocess.run(["gcc", "-shared", "-fPIC", "-o", so, c], check=True)
            from binary_inspector import BinaryFormatInspector
            d = BinaryFormatInspector.inspect(so)
            self.assertIn("open", d["exports"])
            self.assertEqual(d["libc_interposition_candidates"], ["open"])

class TestStringsAndConstants(unittest.TestCase):
    def test_ransom_key_and_tea_delta(self):
        from embedded_data_audit import audit_embedded_data
        blob = b"\x00" * 64 + b"RANSOM-KEY-2026-SECRET" + bytes.fromhex("b979379e")
        r = audit_embedded_data(blob)
        self.assertEqual(r["strings"]["interesting_count"], 1)
        self.assertIn("RANSOM-KEY", r["strings"]["strings"][0]["text"])
        self.assertEqual(r["crypto_constants"][0]["constant"], "tea_delta_0x9e3779b9")

    def test_string_counts_survive_output_cap(self):
        from embedded_data_audit import extract_strings
        data = b"example\0http://local\0" * 4000 + b"\0" + "http://wide".encode("utf-16-le")
        rows = extract_strings(data, cap=3)
        self.assertEqual((rows["count"], rows["interesting_count"]), (8001, 4001))
        self.assertEqual([item["offset"] for item in rows["strings"]], [8, 29, 50])
        self.assertTrue(rows["truncated"])
        self.assertEqual(extract_strings(data, cap=0)["strings"], [])

    def test_wide_string_preview_and_priority(self):
        from embedded_data_audit import extract_strings
        data = b"ordinary\x00\x00" + ("http://wide" + "x" * 300).encode("utf-16-le")
        item = extract_strings(data, cap=1)["strings"][0]
        self.assertEqual(item, {"encoding": "utf16le", "offset": 10, "text": "http://wide" + "x" * 189})


class TestTaskReadiness(unittest.TestCase):
    def test_carver_and_semantic_diff(self):
        from embedded_data_audit import carve_signatures
        img = b"\x00" * 100 + b"\xff\xd8\xff\xe0" + b"\x00" * 50 + b"\xff\xd9"
        hits = carve_signatures(img)
        self.assertEqual(hits[0]["kind"], "jpeg")
        self.assertEqual(hits[0]["span_bytes"], 56)


class TestModelEvidence(unittest.TestCase):
    def test_coded_failure_keeps_mcp_error(self):
        import os
        from unittest.mock import patch
        from mcp_server import BintraMcpServer
        with patch.dict(os.environ, {"BINTRA_MODEL_IR": "1"}):
            reply = BintraMcpServer()._format_tool_result(
                "bintra_inspect_binary", {}, {"status": "error", "error": "test failure"})
        self.assertTrue(reply["isError"])
        self.assertEqual(reply["structuredContent"]["v"], 1)

    def test_precision_provenance_and_reserved_keys(self):
        value = {"status": "success", "s": 22, "s_raw": "original",
                 "limits": {"cap": 2}, "audit_method": "PROC", "delta": 0.000001}
        self.assertEqual(encode(value), value)

    def test_large_model_report_keeps_envelope(self):
        import os
        from unittest.mock import patch
        from mcp_server import BintraMcpServer
        with patch.dict(os.environ, {"BINTRA_MODEL_IR": "1"}):
            reply = BintraMcpServer()._format_tool_result(
                "bintra_inspect_binary", {}, {"status": "success", **{str(i): "abc " * 400 for i in range(500)}})
        self.assertEqual(reply["structuredContent"]["v"], 1)
        self.assertIn("d", reply["structuredContent"])


if __name__ == "__main__":
    unittest.main()
