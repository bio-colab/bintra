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
if __name__ == "__main__":
    unittest.main()

class TestElfSymbols(unittest.TestCase):
    def test_exports_imports_interposition(self):
        import os, subprocess, tempfile
        src = '#define _GNU_SOURCE\n#include <dlfcn.h>\nint open(const char*p,int f,...){return -1;}\n'
        with tempfile.TemporaryDirectory() as td:
            c = os.path.join(td, "h.c"); so = os.path.join(td, "h.so")
            open(c, "w").write(src)
            if subprocess.run(["gcc", "-shared", "-fPIC", "-o", so, c],
                              capture_output=True).returncode:
                self.skipTest("gcc unavailable")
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

class TestTaskReadiness(unittest.TestCase):
    def test_carver_and_semantic_diff(self):
        from embedded_data_audit import carve_signatures
        img = b"\x00" * 100 + b"\xff\xd8\xff\xe0" + b"\x00" * 50 + b"\xff\xd9"
        hits = carve_signatures(img)
        self.assertEqual(hits[0]["kind"], "jpeg")
        self.assertEqual(hits[0]["span_bytes"], 56)
