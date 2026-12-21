import sys, unittest
sys.path.insert(0, "src")
from model_ir import encode, envelope, STATUS_CODES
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
