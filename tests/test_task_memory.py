# -*- coding: utf-8 -*-
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import task_memory as tm


class TestTaskMemory(unittest.TestCase):
    def setUp(self):
        self.ws = tempfile.mkdtemp()
        self.target = os.path.join(self.ws, "t.bin")
        with open(self.target, "wb") as fh:
            fh.write(b"\x7fELF" + b"\x00" * 100)
        self.key = tm.target_key(self.target)

    def test_record_and_recall(self):
        tm.record(self.key, "finding", "ELF x86-64", "inspect", self.ws)
        tm.record(self.key, "hypothesis", "packed?", "entropy", self.ws)
        tm.record(self.key, "question", "entry real?", "triage", self.ws)
        r = tm.recall(self.key, self.ws)
        self.assertEqual(r["findings"], ["ELF x86-64"])
        self.assertEqual(r["hypotheses"], ["packed?"])
        self.assertEqual(r["questions"], ["entry real?"])
        self.assertEqual(r["entries"], 3)

    def test_dedup_and_hash_invalidation(self):
        tm.record(self.key, "finding", "A", "s", self.ws)
        tm.record(self.key, "finding", "A", "s", self.ws)
        self.assertEqual(tm.recall(self.key, self.ws)["entries"], 1)
        with open(self.target, "ab") as fh:
            fh.write(b"x")
        new_key = tm.target_key(self.target)
        self.assertNotEqual(new_key, self.key)
        self.assertEqual(tm.recall(new_key, self.ws)["entries"], 0)

    def test_bad_kind_rejected(self):
        with self.assertRaises(ValueError):
            tm.record(self.key, "fact", "x", "s", self.ws)


if __name__ == "__main__":
    unittest.main()
