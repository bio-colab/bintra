# -*- coding: utf-8 -*-
"""
Bintra CPython Live Memory Forensics (Strictly Read-Only).
Built on top of VirtualMemoryInspector and StructureDissector to inspect
64-bit CPython 3.11/3.12 object layouts (PyObject, PyASCIIObject, PyLongObject,
PyDictObject, PyDictKeysObject) in live processes or raw memory dumps.
"""

import struct
import sys
from typing import Any, Dict, List, Optional, Tuple


class CPythonMemoryForensics:
    """
    Strictly read-only forensic parser for 64-bit CPython heap objects.
    Provides both deterministic raw-buffer parsing (offline/unit-testable)
    and live PID memory inspection via VirtualMemoryInspector + StructureDissector.
    """

    PTR_SIZE = 8  # x64 CPython

    @classmethod
    def parse_pyobject_header(cls, raw: bytes, base_address: int = 0) -> Dict[str, Any]:
        """Parses standard 64-bit PyObject header: ob_refcnt (8B) + ob_type (8B)."""
        if len(raw) < 16:
            return {"status": "error", "error": "Buffer shorter than 16 bytes for PyObject header."}
        ob_refcnt, ob_type = struct.unpack("<qQ", raw[:16])
        errors = cls._header_errors(ob_refcnt, ob_type)
        return {
            "status": "invalid" if errors else "ok",
            "address": hex(base_address),
            "ob_refcnt": ob_refcnt,
            "ob_type_ptr": hex(ob_type),
            "immortal_hint": ob_refcnt >= 0x3FFFFFFF,
            **({"validation_errors": errors} if errors else {}),
        }

    @staticmethod
    def _header_errors(ob_refcnt: int, ob_type: int) -> List[str]:
        """Ground-truth sanity for a PyObject header (cycle 4): garbage
        buffers previously returned status=ok with refcnt ~5e17 and
        immortal_hint=True. Real 3.12 refcounts are 0..0xFFFFFFFF
        (immortal == UINT_MAX); ob_type is a non-null 8-byte-aligned
        pointer outside the null page."""
        errors = []
        if not (0 <= ob_refcnt <= 0xFFFFFFFF):
            errors.append(f"ob_refcnt {ob_refcnt} outside 0..0xFFFFFFFF")
        if ob_type < 0x1000 or ob_type % 8:
            errors.append(f"ob_type_ptr {hex(ob_type)} is null-page or unaligned")
        return errors

    @staticmethod
    def _pyascii_header_size(python_version: Optional[Tuple[int, int]] = None) -> int:
        """Returns 64-bit PyASCIIObject header size for CPython 3.11 (48B with wstr) vs 3.12+ (40B)."""
        ver = python_version if python_version is not None else tuple(sys.version_info[:2])
        return 48 if ver < (3, 12) else 40

    @classmethod
    def inspect_pyascii_buffer(
        cls,
        raw: bytes,
        base_address: int = 0,
        python_version: Optional[Tuple[int, int]] = None,
    ) -> Dict[str, Any]:
        """
        Parses 64-bit CPython PyASCIIObject:
          +0x00: ob_refcnt (8B)
          +0x08: ob_type   (8B)
          +0x10: length    (8B)
          +0x18: hash      (8B)
          +0x20: state     (4B bitfield: interned:2, kind:3, compact:1, ascii:1, ...)
          +0x24: padding   (4B)
          +0x28: wstr      (8B, CPython <=3.11 only; removed in 3.12+)
          payload: +0x30 on <=3.11, +0x28 on 3.12+
        """
        header_size = cls._pyascii_header_size(python_version)
        if len(raw) < header_size:
            return {
                "status": "error",
                "error": f"Buffer shorter than {header_size} bytes for PyASCIIObject.",
            }
        hdr = cls.parse_pyobject_header(raw, base_address)
        length, str_hash, state = struct.unpack("<qqI", raw[16:36])
        kind = (state >> 2) & 0x7
        compact = bool((state >> 5) & 0x1)
        is_ascii = bool((state >> 6) & 0x1)

        errors = list(hdr.get("validation_errors", []))
        if length < 0 or length > 2**31:
            errors.append(f"length {length} implausible for PyASCIIObject")
        if kind not in (1, 2, 4):
            # kind==0 appears in legacy synthetic buffers; declare, don't bless.
            errors.append(f"char_kind {kind} not in (1, 2, 4)")
        preview = None
        if compact and is_ascii and 0 <= length <= 256 and len(raw) >= header_size + length:
            preview = raw[header_size:header_size + length].decode("ascii", errors="replace")

        return {
            **hdr,
            "status": "invalid" if errors else "ok",
            **({"validation_errors": errors} if errors else {}),
            "object_kind": "PyASCIIObject",
            "header_size_bytes": header_size,
            "length": length,
            "hash": hex(str_hash & 0xFFFFFFFFFFFFFFFF),
            "char_kind": kind,
            "compact": compact,
            "is_ascii": is_ascii,
            "value_preview": preview,
        }

    @classmethod
    def inspect_pylong_buffer(
        cls,
        raw: bytes,
        base_address: int = 0,
        python_version: Optional[Tuple[int, int]] = None,
    ) -> Dict[str, Any]:
        """
        Parses 64-bit CPython PyLongObject:
          +0x00: ob_refcnt (8B)
          +0x08: ob_type   (8B)
          +0x10: ob_size   (CPython <=3.11 signed int64) OR lv_tag (CPython 3.12+)
          +0x18: ob_digit[0..] (uint32_t 30-bit limbs)
        """
        if len(raw) < 24:
            return {"status": "error", "error": "Buffer shorter than 24 bytes for PyLongObject."}
        ver = python_version if python_version is not None else tuple(sys.version_info[:2])
        hdr = cls.parse_pyobject_header(raw, base_address)
        errors = list(hdr.get("validation_errors", []))
        if ver < (3, 12):
            (ob_size,) = struct.unpack("<q", raw[16:24])
            if ob_size == 0:
                sign_bits, ndigits = 1, 0
            elif ob_size > 0:
                sign_bits, ndigits = 0, ob_size
            else:
                sign_bits, ndigits = 2, -ob_size
            layout = "ob_size"
        else:
            (lv_tag,) = struct.unpack("<Q", raw[16:24])
            sign_bits = lv_tag & 0x3
            ndigits = lv_tag >> 3
            layout = "lv_tag"
            if sign_bits == 3:
                errors.append("lv_tag sign bits 3 are invalid (0=pos, 1=zero, 2=neg)")
            if sign_bits == 1 and ndigits != 0:
                errors.append("zero PyLong must have ndigits == 0")
        truncated = sign_bits != 1 and ndigits > 0 and len(raw) < 24 + ndigits * 4
        if truncated:
            errors.append(
                f"buffer truncated: {ndigits} limb(s) need {24 + ndigits * 4} bytes, have {len(raw)}"
            )
        val: Optional[int] = None
        if sign_bits == 1:
            val = 0
        elif not truncated and sign_bits in (0, 2) and ndigits <= 4096:
            val = 0
            for i in range(ndigits):
                (limb,) = struct.unpack("<I", raw[24 + i * 4:28 + i * 4])
                if limb >> 30:
                    errors.append(f"limb {i} has bits above the 30-bit digit mask")
                val += (limb & 0x3FFFFFFF) << (30 * i)
            if sign_bits == 2:
                val = -val
        return {
            **hdr,
            "status": "invalid" if errors else "ok",
            **({"validation_errors": errors} if errors else {}),
            "object_kind": "PyLongObject",
            "header_layout": layout,
            "ndigits": ndigits,
            "sign": {0: "positive", 1: "zero", 2: "negative"}.get(sign_bits, "invalid"),
            "decoded_value": val,
        }

    @classmethod
    def inspect_pydict_buffer(
        cls,
        dict_raw: bytes,
        keys_raw: Optional[bytes] = None,
        base_address: int = 0,
    ) -> Dict[str, Any]:
        """
        Parses 64-bit CPython PyDictObject:
          +0x00: ob_refcnt (8B)
          +0x08: ob_type   (8B)
          +0x10: ma_used   (8B)
          +0x18: ma_version_tag (8B)
          +0x20: ma_keys   (8B pointer to PyDictKeysObject)
          +0x28: ma_values (8B pointer to PyDictValues or NULL)
        If `keys_raw` is supplied, also parses PyDictKeysObject header & entry pointers.
        """
        if len(dict_raw) < 48:
            return {"status": "error", "error": "Buffer shorter than 48 bytes for PyDictObject."}
        hdr = cls.parse_pyobject_header(dict_raw, base_address)
        ma_used, ma_version_tag, ma_keys_ptr, ma_values_ptr = struct.unpack("<qQQQ", dict_raw[16:48])
        errors = list(hdr.get("validation_errors", []))
        if ma_used < 0:
            errors.append(f"ma_used {ma_used} is negative")
        if ma_used > 0 and ma_keys_ptr == 0:
            errors.append("ma_used > 0 but ma_keys is NULL")
        result: Dict[str, Any] = {
            **hdr,
            "status": "invalid" if errors else "ok",
            **({"validation_errors": errors} if errors else {}),
            "object_kind": "PyDictObject",

            "ma_used": ma_used,
            "ma_version_tag": hex(ma_version_tag),
            "ma_keys_ptr": hex(ma_keys_ptr),
            "ma_values_ptr": hex(ma_values_ptr),
            "is_split_table": ma_values_ptr != 0,
        }

        if keys_raw and len(keys_raw) >= 32:
            # PyDictKeysObject (CPython 3.11/3.12):
            # +0x00 dk_refcnt (8B), +0x08 dk_log2_size (1B), +0x09 dk_log2_index_bytes (1B),
            # +0x0A dk_kind (1B), +0x0B pad, +0x0C dk_version (4B), +0x10 dk_usable (8B), +0x18 dk_nentries (8B)
            dk_refcnt, log2_sz, log2_idx, dk_kind, _pad, dk_ver, dk_usable, dk_nentries = struct.unpack(
                "<qBBBBIqq", keys_raw[:32]
            )
            # dk_kind selects the entry layout (cycle-4 ground truth on a
            # live 3.12 dict {"alpha":111,"beta":222}: dk_kind=1, entries
            # are 16-byte (key, value) pairs with NO hash; the old fixed
            # 24-byte stride returned garbled key/value pointers).
            #   0 = DICT_KEYS_GENERAL: 24B (me_hash, me_key, me_value)
            #   1/2 = DICT_KEYS_UNICODE(_SPLIT): 16B (me_key, me_value)
            key_errors = []
            if dk_kind not in (0, 1, 2):
                key_errors.append(f"dk_kind {dk_kind} not in (0, 1, 2)")
            if dk_nentries < 0 or dk_nentries > (1 << min(log2_sz, 30)):
                key_errors.append(f"dk_nentries {dk_nentries} exceeds table size")
            entry_size = 24 if dk_kind == 0 else 16
            index_bytes = 1 << min(log2_idx, 10)
            entries_offset = 32 + index_bytes
            entries: List[Dict[str, Any]] = []
            max_entries = min(max(dk_nentries, 0), 32)
            for i in range(max_entries):
                off = entries_offset + i * entry_size
                if off + entry_size > len(keys_raw):
                    break
                if dk_kind == 0:
                    me_hash, me_key, me_val = struct.unpack("<qQQ", keys_raw[off:off + 24])
                    entries.append({
                        "index": i,
                        "me_hash": hex(me_hash & 0xFFFFFFFFFFFFFFFF),
                        "me_key_ptr": hex(me_key),
                        "me_value_ptr": hex(me_val),
                    })
                else:
                    me_key, me_val = struct.unpack("<QQ", keys_raw[off:off + 16])
                    entries.append({
                        "index": i,
                        "me_hash": None,
                        "me_key_ptr": hex(me_key),
                        "me_value_ptr": hex(me_val),
                    })
            result["keys_table"] = {
                "dk_refcnt": dk_refcnt,
                "dk_table_size": 1 << min(log2_sz, 20),
                "dk_kind": dk_kind,
                "dk_usable": dk_usable,
                "dk_nentries": dk_nentries,
                "entry_size_bytes": entry_size,
                "entries_parsed": entries,
                "entries_truncated": len(entries) < max(dk_nentries, 0),
                **({"validation_errors": key_errors} if key_errors else {}),
            }
            if key_errors and result["status"] == "ok":
                result["status"] = "invalid"
                result["validation_errors"] = key_errors
        return result

    @classmethod
    def inspect_live_process(
        cls,
        pid: int,
        address: int,
        object_type: str = "pyobject",
    ) -> Dict[str, Any]:
        """
        Live read-only CPython object inspection using VirtualMemoryInspector & StructureDissector.
        """
        valid_types = ("pyobject", "pyascii", "pylong", "pydict")
        if object_type not in valid_types:
            return {
                "status": "error",
                "pid": pid,
                "address": hex(address),
                "error": f"Unsupported object_type {object_type!r}; expected one of {valid_types}.",
            }

        from .virtual_memory_inspector import VirtualMemoryInspector, StructureDissector

        read_sz = 128 if object_type in ("pyascii", "pylong") else 64
        mem = VirtualMemoryInspector._read_memory_internal(pid, address, read_sz, allow_partial=True)
        _ok_statuses = ("ok", "success", "partial")
        if mem.get("status") not in _ok_statuses or not mem.get("data"):
            return {
                "status": "error",
                "pid": pid,
                "address": hex(address),
                "error": mem.get("error", "Unable to read target process memory."),
            }
        raw = mem["data"]
        struct_res = StructureDissector.dissect(pid, address, size=min(len(raw), 64), struct_name=object_type)

        if object_type == "pydict":
            parsed = cls.inspect_pydict_buffer(raw, base_address=address)
            keys_ptr = int(parsed.get("ma_keys_ptr", "0x0"), 16)
            if keys_ptr:
                kmem = VirtualMemoryInspector._read_memory_internal(pid, keys_ptr, 8192, allow_partial=True)
                if kmem.get("status") in _ok_statuses and kmem.get("data"):
                    parsed = cls.inspect_pydict_buffer(raw, keys_raw=kmem["data"], base_address=address)
        elif object_type == "pyascii":
            parsed = cls.inspect_pyascii_buffer(raw, base_address=address)
        elif object_type == "pylong":
            parsed = cls.inspect_pylong_buffer(raw, base_address=address)
        else:
            parsed = cls.parse_pyobject_header(raw, base_address=address)

        return {
            "status": parsed.get("status", "ok"),
            "pid": pid,
            "cpython_object": parsed,
            "structure_dissection": struct_res,
        }
