# -*- coding: utf-8 -*-
"""Deep structural validation of GGUF containers (metadata KV + tensor info).

The hybrid scan in binary_neural_engine originally only sanity-checked
the 24-byte GGUF header (magic, version, counts fitting the remaining
bytes), which measured 2026-12-19 accepted 22/23 crafted defective
containers as HIGH confidence (precision 0.241 on a 30-fixture
ground-truth corpus). This module parses the full declared structure
instead, and ``apply_gguf_deep_validation`` is wired into the engine
scan itself, so CLI ``scan-hybrid``, triage and MCP ``scan_hybrid``
all downgrade defective containers identically:

- header (magic, version 2/3, tensor/metadata counts),
- every metadata KV (key UTF-8/non-empty/unique, value type 0-12,
  scalar/string/array payloads inside the buffer, bool bytes 0/1,
  general.alignment a UINT32 power of two),
- every tensor info (name non-empty/unique, 0-4 dims, no zero dim,
  known ggml type, quantized block-size divisibility),
- tensor data bounds: data starts at the alignment boundary after the
  tensor infos; each tensor offset must be alignment-multiple and
  offset+byte-size must fit the buffer; tensor data intervals must not
  overlap.

Declared limits: byte sizes are computed only for ggml types in
GGML_TYPE_TRAITS (common float/int/legacy-quant/K-quant types); other
in-range type ids (e.g. IQ/TQ variants) are reported as unverified
warnings, not defects, and their bounds/overlap are not checked. For a
GGUF embedded inside a larger host file, bounds are checked against the
host file end, so host bytes after a truncated embedded tensor can mask
the truncation; that basis is declared in every result.
"""
import struct
from typing import Any, Dict, List, Optional, Tuple

# ggml type id -> (name, block_size_elements, type_size_bytes)
GGML_TYPE_TRAITS: Dict[int, Tuple[str, int, int]] = {
    0: ("F32", 1, 4), 1: ("F16", 1, 2),
    2: ("Q4_0", 32, 18), 3: ("Q4_1", 32, 20),
    6: ("Q5_0", 32, 22), 7: ("Q5_1", 32, 24),
    8: ("Q8_0", 32, 34), 9: ("Q8_1", 32, 36),
    10: ("Q2_K", 256, 84), 11: ("Q3_K", 256, 110),
    12: ("Q4_K", 256, 144), 13: ("Q5_K", 256, 176),
    14: ("Q6_K", 256, 210), 15: ("Q8_K", 256, 292),
    24: ("I8", 1, 1), 25: ("I16", 1, 2), 26: ("I32", 1, 4),
    27: ("I64", 1, 8), 28: ("F64", 1, 8), 30: ("BF16", 1, 2),
}
# Highest ggml type id assigned upstream is well under this; ids beyond
# it cannot be a real tensor type.
MAX_PLAUSIBLE_GGML_TYPE = 40
DEFAULT_ALIGNMENT = 32
MAX_ALIGNMENT = 1 << 20
MAX_COUNT = 1_000_000

# metadata value type id -> fixed payload size (None = variable)
_KV_FIXED_SIZES = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1,
                   10: 8, 11: 8, 12: 8}
_KV_TYPE_NAMES = {0: "UINT8", 1: "INT8", 2: "UINT16", 3: "INT16",
                  4: "UINT32", 5: "INT32", 6: "FLOAT32", 7: "BOOL",
                  8: "STRING", 9: "ARRAY", 10: "UINT64", 11: "INT64",
                  12: "FLOAT64"}


class _Truncated(Exception):
    def __init__(self, phase: str):
        self.phase = phase


class _Reader:
    def __init__(self, data: bytes, start: int):
        self.data = data
        self.pos = start
        self.end = len(data)
        self.phase = "metadata"

    def take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > self.end:
            raise _Truncated(self.phase)
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.take(8))[0]

    def string(self) -> bytes:
        length = self.u64()
        if length > self.end - self.pos:
            raise _Truncated(self.phase)
        return self.take(length)


def _read_kv_value(r: _Reader, vtype: int, defects: List[Dict[str, str]],
                   key_label: str) -> Optional[Any]:
    """Consume one metadata value; return a Python value for scalars."""
    if vtype in _KV_FIXED_SIZES:
        raw = r.take(_KV_FIXED_SIZES[vtype])
        if vtype == 7:  # BOOL: one byte, 0 or 1
            if raw[0] not in (0, 1):
                defects.append({"code": "invalid_metadata_value",
                                "detail": f"{key_label}: BOOL byte is {raw[0]}, not 0/1"})
            return bool(raw[0])
        fmt = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i",
               6: "<f", 10: "<Q", 11: "<q", 12: "<d"}[vtype]
        return struct.unpack(fmt, raw)[0]
    if vtype == 8:  # STRING
        raw = r.string()
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            defects.append({"code": "invalid_metadata_value",
                            "detail": f"{key_label}: STRING value is not valid UTF-8"})
            return None
    if vtype == 9:  # ARRAY: elem type u32, count u64, elements
        elem_type = r.u32()
        count = r.u64()
        if elem_type not in _KV_TYPE_NAMES or elem_type == 9:
            defects.append({"code": "invalid_metadata_value_type",
                            "detail": f"{key_label}: array element type {elem_type} is not a GGUF scalar/string type"})
            raise _Truncated(r.phase)  # cannot know element sizes; stop
        if elem_type in _KV_FIXED_SIZES:
            # Bounds-check before consuming so absurd counts fail fast.
            if count > (r.end - r.pos) // _KV_FIXED_SIZES[elem_type]:
                raise _Truncated(r.phase)
            for _ in range(count):
                _read_kv_value(r, elem_type, defects, key_label)
        else:  # array of strings, each length-prefixed
            if count > (r.end - r.pos) // 8:
                raise _Truncated(r.phase)
            for _ in range(count):
                _read_kv_value(r, 8, defects, key_label)
        return None
    defects.append({"code": "invalid_metadata_value_type",
                    "detail": f"{key_label}: value type {vtype} is not a GGUF metadata type (0-12)"})
    raise _Truncated(r.phase)  # payload size unknown; cannot continue


def validate_gguf(data: bytes, offset: int = 0) -> Dict[str, Any]:
    """Validate the GGUF container starting at ``offset`` in ``data``.

    Returns a dict with ``valid`` (no defects), ``defects`` (list of
    {code, detail}), ``warnings``, parsed counts/alignment, tensor
    summaries, and the declared bounds basis.
    """
    defects: List[Dict[str, str]] = []
    warnings: List[str] = []
    result: Dict[str, Any] = {
        "valid": False,
        "defects": defects,
        "warnings": warnings,
        "bounds_basis": ("file_end" if offset == 0 else
                         "host_file_end (embedded: trailing host bytes can mask tensor truncation)"),
        "metadata_keys": [],
        "tensors": [],
    }
    available = len(data) - offset
    if offset < 0 or available < 24 or data[offset:offset + 4] != b"GGUF":
        defects.append({"code": "invalid_header",
                        "detail": "GGUF magic / 24-byte header not present at offset"})
        return result
    version, tensor_count, kv_count = struct.unpack(
        "<IQQ", data[offset + 4:offset + 24])
    result.update({"version": version, "tensor_count": tensor_count,
                   "metadata_kv_count": kv_count})
    if version not in (2, 3):
        defects.append({"code": "unsupported_version",
                        "detail": f"GGUF version {version} is not 2 or 3"})
        return result
    if tensor_count > MAX_COUNT or kv_count > MAX_COUNT:
        defects.append({"code": "invalid_header",
                        "detail": f"declared counts tensors={tensor_count} metadata_kv={kv_count} exceed sanity cap {MAX_COUNT}"})
        return result

    r = _Reader(data, offset + 24)
    alignment = DEFAULT_ALIGNMENT
    seen_keys = set()
    try:
        for i in range(kv_count):
            raw_key = r.string()
            try:
                key = raw_key.decode("utf-8")
            except UnicodeDecodeError:
                key = ""
                defects.append({"code": "invalid_metadata_key",
                                "detail": f"metadata key #{i} is not valid UTF-8"})
            if key == "" and raw_key == b"":
                defects.append({"code": "invalid_metadata_key",
                                "detail": f"metadata key #{i} is empty"})
            if key and key in seen_keys:
                defects.append({"code": "duplicate_metadata_key",
                                "detail": f"metadata key {key!r} appears more than once"})
            seen_keys.add(key)
            result["metadata_keys"].append(key)
            vtype = r.u32()
            value = _read_kv_value(r, vtype, defects, f"metadata {key!r}")
            if key == "general.alignment":
                if vtype != 4 or not isinstance(value, int):
                    defects.append({"code": "invalid_alignment",
                                    "detail": f"general.alignment must be UINT32, got {_KV_TYPE_NAMES.get(vtype, vtype)}"})
                elif value < 1 or value > MAX_ALIGNMENT or (value & (value - 1)) != 0:
                    defects.append({"code": "invalid_alignment",
                                    "detail": f"general.alignment {value} is not a power of two in [1, {MAX_ALIGNMENT}]"})
                else:
                    alignment = value
        if "general.architecture" not in seen_keys:
            warnings.append("general.architecture metadata absent (required by GGUF spec, tolerated here)")

        r.phase = "tensor_info"
        seen_names = set()
        tensors = []
        for i in range(tensor_count):
            raw_name = r.string()
            try:
                name = raw_name.decode("utf-8")
            except UnicodeDecodeError:
                name = ""
                defects.append({"code": "invalid_tensor_name",
                                "detail": f"tensor #{i} name is not valid UTF-8"})
            if raw_name == b"":
                defects.append({"code": "invalid_tensor_name",
                                "detail": f"tensor #{i} name is empty"})
            if name and name in seen_names:
                defects.append({"code": "duplicate_tensor_name",
                                "detail": f"tensor name {name!r} appears more than once"})
            seen_names.add(name)
            n_dims = r.u32()
            if n_dims > 4:
                defects.append({"code": "invalid_tensor_dimensions",
                                "detail": f"tensor {name!r} declares {n_dims} dimensions (GGUF max 4)"})
            dims = [r.u64() for _ in range(min(n_dims, 64))]
            if n_dims > 64:
                raise _Truncated(r.phase)
            if any(d == 0 for d in dims):
                defects.append({"code": "invalid_tensor_dimensions",
                                "detail": f"tensor {name!r} has a zero dimension {dims}"})
            gtype = r.u32()
            t_offset = r.u64()
            elements = 1
            for d in dims:
                elements *= d
            byte_size: Optional[int] = None
            type_name = None
            if gtype in GGML_TYPE_TRAITS:
                type_name, block, type_size = GGML_TYPE_TRAITS[gtype]
                if dims and block > 1 and dims[0] % block != 0:
                    defects.append({"code": "tensor_block_size_mismatch",
                                    "detail": f"tensor {name!r} first dim {dims[0]} is not a multiple of {type_name} block size {block}"})
                byte_size = elements * type_size // block
            elif gtype > MAX_PLAUSIBLE_GGML_TYPE:
                defects.append({"code": "unknown_tensor_type",
                                "detail": f"tensor {name!r} ggml type {gtype} exceeds plausible range (<= {MAX_PLAUSIBLE_GGML_TYPE})"})
            else:
                warnings.append(f"tensor {name!r} ggml type {gtype} size unverified; bounds/overlap not checked for it")
            if t_offset % alignment != 0:
                defects.append({"code": "tensor_offset_misaligned",
                                "detail": f"tensor {name!r} offset {t_offset} is not a multiple of alignment {alignment}"})
            tensors.append({"name": name, "dimensions": dims, "type": type_name,
                            "type_id": gtype, "offset": t_offset,
                            "byte_size": byte_size})
        result["tensors"] = tensors
        result["alignment"] = alignment
        infos_end_rel = r.pos - offset
        data_start_rel = (infos_end_rel + alignment - 1) // alignment * alignment
        result["tensor_data_start"] = data_start_rel
        intervals = []
        for t in tensors:
            if t["byte_size"] is None:
                continue
            start = data_start_rel + t["offset"]
            end = start + t["byte_size"]
            if end > available:
                defects.append({"code": "tensor_data_out_of_bounds",
                                "detail": f"tensor {t['name']!r} data [{start}, {end}) exceeds available {available} bytes from GGUF start"})
            intervals.append((start, end, t["name"]))
        intervals.sort()
        for (s1, e1, n1), (s2, e2, n2) in zip(intervals, intervals[1:]):
            if s2 < e1:
                defects.append({"code": "tensor_data_overlap",
                                "detail": f"tensors {n1!r} [{s1}, {e1}) and {n2!r} [{s2}, {e2}) overlap"})
    except _Truncated as trunc:
        code = ("metadata_truncated" if trunc.phase == "metadata"
                else "tensor_info_truncated")
        # A defect that already explains why parsing stopped (bad type)
        # is the root cause; only add truncation when it is unexplained.
        if not any(d["code"] == "invalid_metadata_value_type" for d in defects):
            defects.append({"code": code,
                            "detail": f"declared {'metadata KV' if trunc.phase == 'metadata' else 'tensor info'} structure runs past end of buffer"})
    result["valid"] = not defects
    return result


def apply_gguf_deep_validation(scan_result: Dict[str, Any],
                               data: Optional[bytes] = None,
                               file_path: Optional[str] = None) -> Dict[str, Any]:
    """Deep-validate every GGUF finding in a hybrid-scan result in place.

    Single shared wiring for all scan consumers (engine scan, hence CLI
    ``scan-hybrid``, triage ``embedded_ai_scan`` and MCP
    ``bintra_scan_hybrid``): each GGUF finding gains a
    ``gguf_deep_validation`` record; a defective container is downgraded
    to LOW with its defect codes declared in ``details``; a valid
    container keeps its verdict (unverified IQ/TQ-type warnings are
    preserved in the record and declared in ``details``, never silently
    upgraded to a full-consistency claim). ``is_hybrid_binary`` is
    recomputed so LOW-only findings do not make a binary hybrid.
    Idempotent: re-applying to an already-validated result is a no-op
    in effect.
    """
    if not isinstance(scan_result, dict):
        return scan_result
    gguf_findings = [f for f in scan_result.get("findings", []) or []
                     if isinstance(f, dict)
                     and str(f.get("identifier", "")).startswith("GGUF")]
    if not gguf_findings:
        return scan_result
    if data is None:
        try:
            with open(file_path, "rb") as fh:  # type: ignore[arg-type]
                data = fh.read()
        except (OSError, TypeError):
            data = b""
    for finding in gguf_findings:
        try:
            offset = int(str(finding.get("file_offset", "0")), 16)
        except ValueError:
            continue
        deep = validate_gguf(data, offset)
        finding["gguf_deep_validation"] = deep
        if deep["defects"]:
            codes = ", ".join(d["code"] for d in deep["defects"])
            finding["confidence"] = "LOW"
            finding["details"] = (
                f"GGUF header present but deep structural validation "
                f"failed ({codes}); not a verified model container. "
                f"See gguf_deep_validation.defects.")
        elif finding.get("confidence") == "HIGH":
            if deep["warnings"]:
                finding["details"] = (
                    "GGUF container deep-validated with declared "
                    "warnings (unverified tensor types; their "
                    "bounds/overlap not checked): "
                    + "; ".join(deep["warnings"])
                    + ". See gguf_deep_validation.warnings.")
            else:
                finding["details"] = (
                    "GGUF container deep-validated: metadata KV, tensor "
                    "infos, alignment, and tensor data bounds all "
                    "consistent inside the file.")
    scan_result["is_hybrid_binary"] = any(
        f.get("confidence") != "LOW"
        for f in scan_result.get("findings", []) or []
        if isinstance(f, dict))
    return scan_result
