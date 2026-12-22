# -*- coding: utf-8 -*-
"""Weakness roadmap items 4-5 guards (2026-12-19, VM copy only).

Item 4: MCP capabilities summary negotiation. Before: no `summary`
argument existed (rejected as unknown); the only smaller mode was the
legacy `compact`, which the token diet truncates to 20/51 tools with
the omission of descriptions undeclared. Full manifest measured
19,064B. After: summary=true returns all 51 tools at 6,118B (-67.9%)
with summary/descriptions_omitted declared; default unchanged.

Item 5: GGUF deep validation. Before: header+counts sanity only;
on this 30-fixture crafted corpus (7 valid, 23 defective, ground truth
by construction) the scan accepted 22/23 defective containers as HIGH
(precision 0.241, defect detection 1/23). After: metadata KV + tensor
info + alignment/bounds/overlap validation wired into the MCP
scan_hybrid handler; precision/recall/defect-detection 1.000 on the
same corpus, each defect carrying its declared code.
"""
import json
import os
import struct
import sys
import tempfile
import unittest

SRC_DIR = os.path.join(os.path.dirname(__file__), "..", "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)


def _s(x):
    b = x.encode() if isinstance(x, str) else x
    return struct.pack("<Q", len(b)) + b


def _kv(key, vtype, raw):
    return _s(key) + struct.pack("<I", vtype) + raw


def _kv_str(k, v):
    return _kv(k, 8, _s(v))


def _kv_u32(k, v):
    return _kv(k, 4, struct.pack("<I", v))


def _tensor(name, dims, gtype, offset):
    return (_s(name) + struct.pack("<I", len(dims))
            + b"".join(struct.pack("<Q", d) for d in dims)
            + struct.pack("<I", gtype) + struct.pack("<Q", offset))


def _build(kvs, tensors, data=b"", version=3, tensor_count=None,
           kv_count=None, align=32, pad_to_data=True):
    tc = len(tensors) if tensor_count is None else tensor_count
    kc = len(kvs) if kv_count is None else kv_count
    body = b"GGUF" + struct.pack("<IQQ", version, tc, kc)
    body += b"".join(kvs) + b"".join(tensors)
    if pad_to_data:
        body += bytes((-len(body)) % align)
    return body + data


_VALID_KVS = [_kv_str("general.architecture", "llama"),
              _kv_u32("general.alignment", 32)]
_VALID_TENSORS = [_tensor("token_embd.weight", [4], 0, 0),
                  _tensor("blk.0.attn_q.weight", [32], 8, 32)]
_VALID_DATA = bytes(range(66))
_VALID = _build(_VALID_KVS, _VALID_TENSORS, _VALID_DATA)


def _fixtures():
    """name -> (bytes, expected_valid, expected_defect_code_or_None)"""
    f = {
        "valid_v3": (_VALID, True, None),
        "valid_v2": (_build(_VALID_KVS, _VALID_TENSORS, _VALID_DATA,
                            version=2), True, None),
        "valid_align16": (_build(
            [_kv_str("general.architecture", "llama"),
             _kv_u32("general.alignment", 16)],
            [_tensor("a", [4], 0, 0), _tensor("b", [4], 0, 16)],
            bytes(32), align=16), True, None),
        "valid_no_tensors": (_build(_VALID_KVS, [], b""), True, None),
        "valid_embedded_prefix": (b"\x90" * 64 + _VALID + b"\xcc" * 16,
                                  True, None),
        "valid_trailing_bytes": (_VALID + b"\xcc" * 100, True, None),
    }
    kvs = [_kv_str("general.architecture", "llama"),
           _kv("u8", 0, struct.pack("<B", 7)),
           _kv("i8", 1, struct.pack("<b", -7)),
           _kv("u16", 2, struct.pack("<H", 7)),
           _kv("i16", 3, struct.pack("<h", -7)),
           _kv("u32", 4, struct.pack("<I", 7)),
           _kv("i32", 5, struct.pack("<i", -7)),
           _kv("f32", 6, struct.pack("<f", 1.5)),
           _kv("bool", 7, b"\x01"),
           _kv("arr_str", 9, struct.pack("<IQ", 8, 2) + _s("x") + _s("yy")),
           _kv("arr_u32", 9, struct.pack("<IQ", 4, 3)
               + struct.pack("<III", 1, 2, 3)),
           _kv("u64", 10, struct.pack("<Q", 7)),
           _kv("i64", 11, struct.pack("<q", -7)),
           _kv("f64", 12, struct.pack("<d", 2.5))]
    f["valid_all_kv_types"] = (_build(kvs, [_tensor("a", [4], 0, 0)],
                                      bytes(16)), True, None)

    def defect(name, blob, code):
        f[name] = (blob, False, code)

    defect("truncated_tensor_data",
           _build(_VALID_KVS, _VALID_TENSORS, _VALID_DATA[:40]),
           "tensor_data_out_of_bounds")
    defect("bad_offset_alignment",
           _build(_VALID_KVS, [_tensor("a", [4], 0, 8)], bytes(64)),
           "tensor_offset_misaligned")
    defect("offset_beyond_eof",
           _build(_VALID_KVS, [_tensor("a", [4], 0, 32 * 1000)], bytes(64)),
           "tensor_data_out_of_bounds")
    defect("duplicate_metadata_key",
           _build(_VALID_KVS + [_kv_str("general.architecture", "gpt")],
                  _VALID_TENSORS, _VALID_DATA),
           "duplicate_metadata_key")
    defect("duplicate_tensor_name",
           _build(_VALID_KVS, [_tensor("a", [4], 0, 0),
                               _tensor("a", [4], 0, 32)], bytes(64)),
           "duplicate_tensor_name")
    defect("bad_alignment_24",
           _build([_kv_str("general.architecture", "llama"),
                   _kv_u32("general.alignment", 24)],
                  [_tensor("a", [4], 0, 0)], bytes(64)),
           "invalid_alignment")
    defect("bad_alignment_0",
           _build([_kv_str("general.architecture", "llama"),
                   _kv_u32("general.alignment", 0)],
                  [_tensor("a", [4], 0, 0)], bytes(64)),
           "invalid_alignment")
    defect("alignment_wrong_type",
           _build([_kv_str("general.alignment", "32")],
                  [_tensor("a", [4], 0, 0)], bytes(64)),
           "invalid_alignment")
    defect("bad_kv_type_99",
           _build(_VALID_KVS + [_kv("x", 99, bytes(8))],
                  _VALID_TENSORS, _VALID_DATA),
           "invalid_metadata_value_type")
    defect("truncated_kv_string",
           _build([_kv("general.architecture", 8,
                       struct.pack("<Q", 9999) + b"llama")], [], b""),
           "metadata_truncated")
    defect("array_count_absurd",
           _build([_kv("arr", 9, struct.pack("<IQ", 4, 10 ** 9)
                       + bytes(16))], [], b""),
           "metadata_truncated")
    defect("kv_count_mismatch_truncated",
           _build(_VALID_KVS[:1], [], b"", kv_count=2, pad_to_data=False),
           "metadata_truncated")
    defect("tensor_count_mismatch_truncated_info",
           _build(_VALID_KVS, _VALID_TENSORS[:1], b"", tensor_count=2,
                  pad_to_data=False),
           "tensor_info_truncated")
    defect("tensor_ndims_5",
           _build(_VALID_KVS, [_tensor("a", [2, 2, 2, 2, 2], 0, 0)],
                  bytes(128)),
           "invalid_tensor_dimensions")
    defect("tensor_dim_zero",
           _build(_VALID_KVS, [_tensor("a", [0], 0, 0)], bytes(64)),
           "invalid_tensor_dimensions")
    defect("unknown_ggml_type",
           _build(_VALID_KVS, [_tensor("a", [4], 999, 0)], bytes(64)),
           "unknown_tensor_type")
    defect("overlapping_tensors",
           _build(_VALID_KVS, [_tensor("a", [64], 0, 0),
                               _tensor("b", [64], 0, 32)], bytes(512)),
           "tensor_data_overlap")
    defect("empty_metadata_key",
           _build([_kv_str("", "x")], [], b""), "invalid_metadata_key")
    defect("nonutf8_metadata_key",
           _build([_kv(b"\xff\xfe", 4, struct.pack("<I", 1))], [], b""),
           "invalid_metadata_key")
    defect("bool_value_2",
           _build([_kv("flag", 7, b"\x02")], [], b""),
           "invalid_metadata_value")
    defect("quantized_block_mismatch",
           _build(_VALID_KVS, [_tensor("a", [30], 8, 0)], bytes(128)),
           "tensor_block_size_mismatch")
    defect("tensor_name_empty",
           _build(_VALID_KVS, [_tensor("", [4], 0, 0)], bytes(64)),
           "invalid_tensor_name")
    defect("bad_version_99",
           _build(_VALID_KVS, _VALID_TENSORS, _VALID_DATA, version=99),
           "unsupported_version")
    return f


class TestCapabilitiesSummaryNegotiation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from mcp_server import BintraMcpServer
        cls.srv = BintraMcpServer()

    def _caps(self, args):
        resp = self.srv.handle_tools_call(
            {"name": "bintra_list_capabilities", "arguments": args})
        text = resp["content"][0]["text"]
        return text, json.loads(text)

    def test_default_unchanged_full_manifest(self):
        _, data = self._caps({})
        self.assertNotIn("summary", data)
        self.assertNotIn("descriptions_omitted", data)
        self.assertEqual(len(data["tools"]), data["total_tools"])
        for entry in data["tools"]:
            self.assertIn("description", entry)
            self.assertIn("capability", entry)

    def test_summary_all_tools_descriptions_omitted_declared(self):
        full_text, full = self._caps({})
        text, data = self._caps({"summary": True})
        self.assertIs(data["summary"], True)
        self.assertIs(data["descriptions_omitted"], True)
        # Every tool survives summary mode (legacy compact truncated
        # the manifest to 20 entries via the token diet).
        self.assertEqual(data["total_tools"], full["total_tools"])
        self.assertEqual(len(data["tools"]), full["total_tools"])
        self.assertEqual([t["name"] for t in data["tools"]],
                         [t["name"] for t in full["tools"]])
        for entry in data["tools"]:
            self.assertEqual(sorted(entry.keys()),
                             ["access_mode", "environment",
                              "host_supported", "name"])
        # Measured 19,064B -> 6,118B (-67.9%); guard the order of
        # magnitude, not the exact byte count.
        self.assertLess(len(text.encode()), len(full_text.encode()) * 0.45)

    def test_summary_respects_platform_filter(self):
        _, full = self._caps({"platform_filter": "windows_native"})
        _, data = self._caps({"summary": True,
                              "platform_filter": "windows_native"})
        self.assertEqual(data["total_tools"], full["total_tools"])
        self.assertTrue(all(t["environment"] == "windows_native"
                            for t in data["tools"]))

    def test_summary_declared_in_input_schema(self):
        from bintra_mcp.tool_schemas import TOOLS_REGISTRY
        tool = next(t for t in TOOLS_REGISTRY
                    if t["name"] == "bintra_list_capabilities")
        self.assertIn("summary", tool["inputSchema"]["properties"])


class TestGgufDeepValidation(unittest.TestCase):
    def test_corpus_precision_recall_and_defect_codes(self):
        from gguf_deep_validation import validate_gguf
        tp = fp = fn = tn = 0
        for name, (blob, valid, code) in _fixtures().items():
            offset = blob.find(b"GGUF")
            res = validate_gguf(blob, offset)
            codes = [d["code"] for d in res["defects"]]
            if valid:
                self.assertTrue(res["valid"], f"{name}: {codes}")
                self.assertEqual(codes, [], name)
                tp += 1
            else:
                self.assertFalse(res["valid"], name)
                self.assertIn(code, codes, f"{name}: {codes}")
                tn += 1
            if res["valid"] and not valid:
                fp += 1
            if valid and not res["valid"]:
                fn += 1
        self.assertEqual((fp, fn), (0, 0))
        self.assertEqual(tp / (tp + fp), 1.0)   # precision
        self.assertEqual(tp / (tp + fn), 1.0)   # recall
        self.assertEqual(tn, 23)                # defect detection 23/23

    def test_mcp_scan_hybrid_downgrades_defective_gguf(self):
        from mcp_server import BintraMcpServer
        srv = BintraMcpServer()
        for name, (blob, valid, code) in _fixtures().items():
            if name == "bad_version_99":
                continue  # engine emits no finding for unknown versions
            with tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "x.bin")
                with open(path, "wb") as fh:
                    fh.write(blob)
                resp = srv.handle_tools_call(
                    {"name": "bintra_scan_hybrid",
                     "arguments": {"file_path": path}})
            data = json.loads(resp["content"][0]["text"])
            gg = [f for f in data["findings"]
                  if f["identifier"].startswith("GGUF")]
            self.assertTrue(gg, name)
            for finding in gg:
                self.assertIn("gguf_deep_validation", finding, name)
            high = any(f["confidence"] == "HIGH" for f in gg)
            self.assertEqual(high, valid, name)
            if not valid:
                codes = [d["code"] for f in gg
                         for d in f["gguf_deep_validation"]["defects"]]
                self.assertIn(code, codes, name)
                self.assertFalse(data["is_hybrid_binary"], name)

    def test_valid_gguf_details_declare_deep_validation(self):
        from mcp_server import BintraMcpServer
        srv = BintraMcpServer()
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "model.gguf")
            with open(path, "wb") as fh:
                fh.write(_VALID)
            resp = srv.handle_tools_call(
                {"name": "bintra_scan_hybrid",
                 "arguments": {"file_path": path}})
        data = json.loads(resp["content"][0]["text"])
        gg = [f for f in data["findings"]
              if f["identifier"].startswith("GGUF")]
        self.assertEqual(len(gg), 1)
        self.assertEqual(gg[0]["confidence"], "HIGH")
        self.assertIn("deep-validated", gg[0]["details"])
        deep = gg[0]["gguf_deep_validation"]
        self.assertTrue(deep["valid"])
        self.assertEqual(deep["alignment"], 32)
        self.assertEqual([t["name"] for t in deep["tensors"]],
                         ["token_embd.weight", "blk.0.attn_q.weight"])
        self.assertTrue(data["is_hybrid_binary"])


if __name__ == "__main__":
    unittest.main()
