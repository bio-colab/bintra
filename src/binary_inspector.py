#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bintra Binary Format Inspector (split from binary_neural_engine, weakness roadmap item 3).

Zero-dependency PE32/PE32+/ELF inspection: headers, sections, imports/exports,
security mitigations, RVA <-> file-offset mapping, entropy and checksums.
Importing this module must stay cheap: stdlib only at import time, numpy is
lazy (first array use), and matcher/sensory/capstone are never pulled in.
binary_neural_engine re-exports BinaryFormatInspector for backward compat.
"""
from __future__ import annotations

import ast
import hashlib
import os
import struct
from typing import Any, Dict, List, Optional, Union


class _LazyNumpy:
    # numpy import costs ~160ms; defer until first real use so inspect/
    # host paths that never touch arrays start fast.
    _mod = None
    def __getattr__(self, name):
        if _LazyNumpy._mod is None:
            import numpy
            _LazyNumpy._mod = numpy
        return getattr(_LazyNumpy._mod, name)


np = _LazyNumpy()


class BinaryFormatInspector:
    """
    Analytical Vision & Spatial Sense for Executables:
    Zero-dependency parser for Windows PE (PE32 / PE32+) and ELF headers,
    security mitigations (ASLR, DEP, CFG), Data Directories, and RVA <-> File Offset mapping.
    """

    IMAGE_SCN_MEM_EXECUTE = 0x20000000
    IMAGE_SCN_MEM_READ = 0x40000000
    IMAGE_SCN_MEM_WRITE = 0x80000000

    # COFF File Header Characteristics
    IMAGE_FILE_RELOCS_STRIPPED = 0x0001
    IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002
    IMAGE_FILE_LINE_NUMS_STRIPPED = 0x0004
    IMAGE_FILE_LOCAL_SYMS_STRIPPED = 0x0008
    IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
    IMAGE_FILE_32BIT_MACHINE = 0x0100
    IMAGE_FILE_DEBUG_STRIPPED = 0x0200
    IMAGE_FILE_DLL = 0x2000

    # Optional Header DllCharacteristics
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA = 0x0020
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040
    IMAGE_DLLCHARACTERISTICS_NX_COMPAT = 0x0100
    IMAGE_DLLCHARACTERISTICS_NO_SEH = 0x0400
    IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000

    METADATA_FIELDS = ("file_size", "modified_utc", "created_utc", "sha256")

    DATA_DIRECTORY_NAMES = [
        "ExportTable", "ImportTable", "ResourceTable", "ExceptionTable",
        "CertificateTable", "BaseRelocationTable", "Debug", "Architecture",
        "GlobalPtr", "TLSTable", "LoadConfigTable", "BoundImport",
        "IAT", "DelayImportDescriptor", "CLRRuntimeHeader", "Reserved"
    ]

    @staticmethod
    def compute_shannon_entropy(data: bytes) -> float:
        """Computes Shannon entropy in bits per byte [0.0, 8.0]."""
        if not data:
            return 0.0
        counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
        probs = counts[counts > 0] / float(len(data))
        return float(-np.sum(probs * np.log2(probs)))

    @staticmethod
    def inspect(file_path: str, fields=None) -> Dict[str, Any]:
        """Inspect a file, or select metadata without parsing it.

        Upstream contract (39a8d82) housed here rather than grafted from
        binary_neural_engine, so direct binary_inspector importers and
        engine re-export importers see identical behavior on one class.
        """
        if fields is not None and (
            not isinstance(fields, list) or not fields
            or any(key not in BinaryFormatInspector.METADATA_FIELDS for key in fields)
        ):
            raise ValueError(
                f"fields must be a non-empty list drawn from {BinaryFormatInspector.METADATA_FIELDS}")
        try:
            info = os.stat(file_path)
        except FileNotFoundError:
            if fields is not None:
                raise
            return {
                "format": "FILE_NOT_FOUND",
                "error": f"Target file does not exist: {file_path}",
                "file_path": file_path,
            }
        from security.file_metadata import file_metadata
        metadata = file_metadata(info)
        if fields is not None:
            if "sha256" in fields:
                metadata["sha256"] = BinaryFormatInspector.compute_sha256(file_path)
            return {key: metadata[key] for key in fields}
        contents = BinaryFormatInspector._inspect_contents(file_path)
        if contents.get("format") == "FILE_NOT_FOUND":
            return contents
        # Embedded-data audit (2026-12-21 measured gaps): XOR strings,
        # permutation S-boxes, sub-section entropy regions, calibration
        # container + checksum validation. Bounded and declared inside.
        try:
            from embedded_data_audit import MAX_SCAN_BYTES, audit_embedded_data
            with open(file_path, "rb") as fh:
                # Bounded read: the audit scans at most MAX_SCAN_BYTES;
                # +1 byte preserves its truncated flag without loading
                # a multi-GB target into memory (PR #4 Codex finding).
                contents["embedded_data"] = audit_embedded_data(
                    fh.read(MAX_SCAN_BYTES + 1))
        except Exception as exc:
            contents["embedded_data"] = {"error": str(exc),
                                         "findings_count": 0}
        return {**contents, **metadata}

    @staticmethod
    def _inspect_contents(file_path: str) -> Dict[str, Any]:
        if not os.path.exists(file_path):
            return {
                "format": "FILE_NOT_FOUND",
                "error": f"Target file does not exist: {file_path}",
                "file_path": file_path
            }
        if os.path.getsize(file_path) == 0:
            return {
                "format": "EMPTY_FILE",
                "size": 0,
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "error": "File is empty (0 bytes)."
            }
        with open(file_path, "rb") as f:
            magic = f.read(4)

        if magic.startswith(b"MZ"):
            return BinaryFormatInspector._parse_pe(file_path)
        elif magic.startswith(b"\x7fELF"):
            return BinaryFormatInspector._parse_elf(file_path)
        elif BinaryFormatInspector._is_python_source(file_path):
            return BinaryFormatInspector._parse_python(file_path)
        elif BinaryFormatInspector._shebang_interpreter(file_path):
            return BinaryFormatInspector._parse_script(file_path)
        else:
            # Upstream 1.3.0 raw profile: distribution + map candidates.
            from binary_patterns import MAP_BYTES, raw_profile
            size = os.path.getsize(file_path)
            with open(file_path, "rb") as stream:
                profile = raw_profile(stream.read(MAP_BYTES), size)
            return {
                **profile,
                "format": "RAW_BINARY",
                "size": size,
                "sha256": BinaryFormatInspector.compute_sha256(file_path)
            }

    @staticmethod
    def _is_python_source(file_path: str) -> bool:
        if file_path.lower().endswith((".py", ".pyw", ".pyi")):
            return True
        try:
            with open(file_path, "rb") as f:
                first_line = f.readline(256)
            return first_line.startswith(b"#!") and b"python" in first_line.lower()
        except Exception:
            return False

    @staticmethod
    def _shebang_interpreter(file_path: str) -> Optional[str]:
        """Interpreter named by a ``#!`` first line, else None.

        Ground truth (audit area 3): /usr/bin/git on this VM is a symlink to
        a 9,768-byte ``#!/bin/bash -p`` wrapper script. inspect called it
        RAW_BINARY and triage then failed pe_deep_forensics with "missing MZ
        header" -- a shell script is neither raw binary nor a broken PE.
        """
        try:
            with open(file_path, "rb") as f:
                first_line = f.readline(256)
        except Exception:
            return None
        if not first_line.startswith(b"#!"):
            return None
        interp = first_line[2:].decode("utf-8", errors="replace").strip()
        return interp or None

    @staticmethod
    def _parse_script(file_path: str) -> Dict[str, Any]:
        with open(file_path, "rb") as f:
            data = f.read()
        return {
            "format": "SCRIPT",
            "size": len(data),
            "sha256": BinaryFormatInspector.compute_sha256(file_path),
            "interpreter": BinaryFormatInspector._shebang_interpreter(file_path),
            "lines_of_code": len(data.decode("utf-8", errors="replace").splitlines()),
        }

    @staticmethod
    def _parse_python(file_path: str) -> Dict[str, Any]:
        size = os.path.getsize(file_path)
        sha256 = BinaryFormatInspector.compute_sha256(file_path)
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            src_text = f.read()
        lines_of_code = len(src_text.splitlines())
        imports: List[str] = []
        functions: List[str] = []
        classes: List[str] = []
        security_flags: List[str] = []
        ast_nodes_count = 0
        control_flow_branches = 0
        syntax_error = None
        ast_valid = False

        try:
            tree = ast.parse(src_text, filename=file_path)
            ast_valid = True
            for node in ast.walk(tree):
                ast_nodes_count += 1
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    # Relative imports (``from . import wavio`` in the
                    # workspace sampler.py) have module=None; recording ""
                    # put an empty string in the imports list. Keep the
                    # leading dots that carry the relative level instead.
                    mod = "." * node.level + (node.module or "")
                    imports.append(mod)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    functions.append(node.name)
                elif isinstance(node, ast.ClassDef):
                    classes.append(node.name)
                elif isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With)):
                    control_flow_branches += 1
                elif isinstance(node, ast.Call):
                    func = node.func
                    call_name = None
                    if isinstance(func, ast.Name):
                        call_name = func.id
                    elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                        call_name = f"{func.value.id}.{func.attr}"
                    if call_name in ("eval", "exec", "compile", "os.system", "subprocess.run", "subprocess.Popen", "pickle.loads", "marshal.loads"):
                        if call_name not in security_flags:
                            security_flags.append(call_name)
        except SyntaxError as exc:
            syntax_error = f"{exc.msg} (line {exc.lineno})"

        return {
            "format": "PYTHON_SOURCE",
            "size": size,
            "sha256": sha256,
            "python_ast_valid": ast_valid,
            "syntax_error": syntax_error,
            "lines_of_code": lines_of_code,
            "ast_nodes_count": ast_nodes_count,
            "control_flow_branches": control_flow_branches,
            "imports_count": len(sorted(set(imports))),
            "imports": sorted(set(imports))[:50],
            "imports_truncated": len(set(imports)) > 50,
            "functions_count": len(functions),
            "classes_count": len(classes),
            "top_level_symbols": sorted(set(classes + functions))[:50],
            "top_level_symbols_truncated": len(set(classes + functions)) > 50,
            "ast_security_flags": sorted(security_flags),
        }

    @staticmethod
    def compute_sha256(file_path: str) -> str:
        # Lazy: security package import is not stdlib-cheap; open_read
        # preserves Win32 sharing/lock errors upstream relies on.
        from security._win32 import open_read
        sha = hashlib.sha256()
        with open_read(file_path) as f:
            while chunk := f.read(65536):
                sha.update(chunk)
        return sha.hexdigest()

    @staticmethod
    def calculate_pe_checksum(file_bytes: Union[bytearray, bytes], pe_offset: int) -> int:
        """Computes official Microsoft PE image checksum as defined by CheckSumMappedFile."""
        checksum_offset = pe_offset + 24 + 64
        temp = bytearray(file_bytes)
        if len(temp) >= checksum_offset + 4:
            temp[checksum_offset:checksum_offset + 4] = b"\x00\x00\x00\x00"

        even_len = len(temp) & ~1
        if even_len > 0:
            words = np.frombuffer(temp, dtype="<u2", count=even_len // 2)
            total = int(np.sum(words, dtype=np.uint64))
        else:
            total = 0
        if len(temp) % 2 != 0:
            total += temp[-1]
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        final_checksum = (total & 0xFFFFFFFF) + len(file_bytes)
        return final_checksum & 0xFFFFFFFF

    @staticmethod
    def rva_to_offset(pe_info: Dict[str, Any], rva: int) -> Optional[int]:
        """Spatial Sense: Converts a Relative Virtual Address (RVA) to a raw file offset."""
        if 0 <= rva < pe_info.get("flat_file_span", 0):
            return rva
        for sec in pe_info.get("sections", []):
            vaddr = int(sec["virtual_address"], 16) if isinstance(sec["virtual_address"], str) else int(sec["virtual_address"])
            vsize = max(int(sec["virtual_size"]), int(sec["raw_size"]))
            if vaddr <= rva < vaddr + vsize:
                delta = rva - vaddr
                if delta < int(sec["raw_size"]):
                    return int(sec["raw_offset"]) + delta
        return None

    @staticmethod
    def offset_to_rva(pe_info: Dict[str, Any], file_offset: int) -> Optional[int]:
        """Spatial Sense: Converts a raw file offset to a Relative Virtual Address (RVA)."""
        if 0 <= file_offset < pe_info.get("flat_file_span", 0):
            return file_offset
        for sec in pe_info.get("sections", []):
            raw_off = int(sec["raw_offset"])
            raw_sz = int(sec["raw_size"])
            if raw_off <= file_offset < raw_off + raw_sz:
                vaddr = int(sec["virtual_address"], 16) if isinstance(sec["virtual_address"], str) else int(sec["virtual_address"])
                return vaddr + (file_offset - raw_off)
        return None


    @staticmethod
    def _infer_flat_span(f, file_size) -> bool:
        """Sectionless low-alignment PE32 can map file bytes directly.

        Bound the inference to file-backed bytes, never the zero-filled
        tail. Conditions from upstream 39a8d82.
        """
        try:
            pos = f.tell()
        except Exception:
            pos = None
        try:
            if file_size < 0x40:
                return False
            f.seek(0x3C)
            raw = f.read(4)
            if len(raw) < 4:
                return False
            (pe_offset,) = struct.unpack("<I", raw)
            if pe_offset + 24 > file_size:
                return False
            f.seek(pe_offset)
            if f.read(4) != b"PE\x00\x00":
                return False
            coff = f.read(20)
            if len(coff) < 20:
                return False
            machine, num_sections, _ts, _sym, _nsym, opt_hdr_size, _chars = \
                struct.unpack("<HHIIIHH", coff)
            opt_start = pe_offset + 24
            f.seek(opt_start)
            read_size = max(opt_hdr_size, 128) if opt_hdr_size > 0 else 0
            opt_bytes = f.read(min(read_size, max(0, file_size - opt_start)))
            if not (num_sections == 0 and machine == 0x14C and opt_hdr_size >= 2
                    and len(opt_bytes) >= max(96, opt_hdr_size)
                    and struct.unpack_from("<H", opt_bytes, 0)[0] == 0x10B):
                return False
            alignment, file_alignment = struct.unpack_from("<II", opt_bytes, 32)
            image_size, headers_size = struct.unpack_from("<II", opt_bytes, 56)
            return (0 < alignment < 4096 and alignment == file_alignment
                    and alignment & (alignment - 1) == 0
                    and opt_start + opt_hdr_size <= headers_size <= file_size <= image_size
                    and headers_size % alignment == 0)
        except Exception:
            return False
        finally:
            if pos is not None:
                try:
                    f.seek(pos)
                except Exception:
                    pass

    @staticmethod
    def _apply_flat_span(pe_info, f, file_size) -> None:
        if "flat_file_span" not in pe_info and BinaryFormatInspector._infer_flat_span(f, file_size):
            pe_info["flat_file_span"] = file_size
            pe_info["address_mapping"] = "INFERRED_FLAT_PE32"

    @staticmethod
    def _text_editor_evidence(pe, prefix, file_size):
        """A positive hypothesis needs independent UI, file I/O and format signals."""
        signals = {}
        for table in ("imports", "delay_imports"):
            for module, functions in pe[table]["modules"].items():
                dll = module.lower()
                if dll == "comdlg32.dll":
                    names = {"GetOpenFileName": "open_dialog", "GetSaveFileName": "save_dialog",
                             "ReplaceText": "replace_dialog", "FindText": "find_dialog"}
                elif dll in ("kernel32.dll", "kernelbase.dll") or dll.startswith("api-ms-win-core-file-"):
                    names = {"ReadFile": "read_file", "WriteFile": "write_file"}
                else:
                    continue
                for fn in functions:
                    if not isinstance(fn, str):
                        continue
                    key = fn[:-1] if dll == "comdlg32.dll" and fn.endswith(("A", "W")) else fn
                    if key in names:
                        signals.setdefault(names[key], {"source": table, "module": module, "symbol": fn})
        data = prefix.lower()
        for kind, literals in (
            ("rich_edit", ("richedit50w\0", "richedit20w\0", "richedit20a\0")),
            ("text_format", ("*.txt", ".txt\0", ".rtf\0")),
        ):
            for literal in literals:
                for encoding in ("ascii", "utf-16le"):
                    offset = data.find(literal.encode(encoding))
                    if offset >= 0:
                        signals[kind] = {"source": "literal", "offset": offset, "encoding": encoding,
                                         "value": literal.rstrip("\0")}
                        break
                if kind in signals:
                    break
        text_ui = "rich_edit" in signals or {"find_dialog", "replace_dialog"} <= signals.keys()
        candidate = text_ui and {"text_format", "read_file", "write_file"} <= signals.keys()
        return {"hypothesis": "text_editor", "state": "candidate" if candidate else "unknown",
                "signals": signals, "literal_bytes_scanned": len(prefix),
                "literal_scan_truncated": len(prefix) < file_size, "runtime_behavior": "unverified"}

    @staticmethod
    def _parse_pe(file_path: str) -> Dict[str, Any]:
        with open(file_path, "rb") as f:
            file_size = os.fstat(f.fileno()).st_size
            if file_size < 0x40:
                return {"format": "CORRUPT_PE"}
            f.seek(0x3C)
            pe_offset_bytes = f.read(4)
            if len(pe_offset_bytes) < 4:
                return {"format": "CORRUPT_PE"}
            (pe_offset,) = struct.unpack("<I", pe_offset_bytes)
            if pe_offset + 24 > file_size:
                return {"format": "CORRUPT_PE"}

            f.seek(pe_offset)
            pe_sig = f.read(4)
            if pe_sig != b"PE\x00\x00":
                return {"format": "INVALID_PE"}

            coff = f.read(20)
            if len(coff) < 20:
                return {"format": "CORRUPT_PE"}
            machine, num_sections, time_date, sym_ptr, num_sym, opt_hdr_size, characteristics = struct.unpack(
                "<HHIIIHH", coff
            )

            machine_str = {
                0x014C: "i386 (x86)",
                0x8664: "AMD64 (x86-64)",
                0xAA64: "ARM64 (AArch64)",
                0x01C0: "ARM"
            }.get(machine, f"Unknown (0x{machine:04X})")

            opt_start = pe_offset + 24
            f.seek(opt_start)
            read_size = max(opt_hdr_size, 128) if opt_hdr_size > 0 else 0
            opt_bytes = f.read(min(read_size, max(0, file_size - opt_start)))

            pe_type = "PE32"
            entry_point_rva = 0
            image_base = 0
            subsystem = 0
            dll_chars = 0
            stored_checksum = 0
            data_directories: Dict[str, Dict[str, Any]] = {}

            if len(opt_bytes) >= 2:
                (opt_magic,) = struct.unpack_from("<H", opt_bytes, 0)
                if opt_magic == 0x20B:
                    pe_type = "PE32+ (64-bit)"
                elif opt_magic == 0x10B:
                    pe_type = "PE32 (32-bit)"

                if len(opt_bytes) >= 20:
                    (entry_point_rva,) = struct.unpack_from("<I", opt_bytes, 16)
                elif file_size >= opt_start + 20:
                    f.seek(opt_start + 16)
                    raw_ep = f.read(4)
                    if len(raw_ep) == 4:
                        (entry_point_rva,) = struct.unpack("<I", raw_ep)

                if opt_magic == 0x20B and len(opt_bytes) >= 88:
                    (image_base,) = struct.unpack_from("<Q", opt_bytes, 24)
                    (stored_checksum,) = struct.unpack_from("<I", opt_bytes, 64)
                    (subsystem, dll_chars) = struct.unpack_from("<HH", opt_bytes, 68)
                    if len(opt_bytes) >= 112:
                        (num_rva_sizes,) = struct.unpack_from("<I", opt_bytes, 108)
                        dd_offset = 112
                        for idx in range(min(num_rva_sizes, 16)):
                            if dd_offset + 8 <= len(opt_bytes):
                                dd_rva, dd_size = struct.unpack_from("<II", opt_bytes, dd_offset)
                                if dd_rva > 0 or dd_size > 0:
                                    data_directories[BinaryFormatInspector.DATA_DIRECTORY_NAMES[idx]] = {
                                        "rva": hex(dd_rva),
                                        "size": dd_size
                                    }
                                dd_offset += 8
                elif opt_magic == 0x10B and len(opt_bytes) >= 72:
                    (image_base,) = struct.unpack_from("<I", opt_bytes, 28)
                    (stored_checksum,) = struct.unpack_from("<I", opt_bytes, 64)
                    (subsystem, dll_chars) = struct.unpack_from("<HH", opt_bytes, 68)
                    if len(opt_bytes) >= 96:
                        (num_rva_sizes,) = struct.unpack_from("<I", opt_bytes, 92)
                        dd_offset = 96
                        for idx in range(min(num_rva_sizes, 16)):
                            if dd_offset + 8 <= len(opt_bytes):
                                dd_rva, dd_size = struct.unpack_from("<II", opt_bytes, dd_offset)
                                if dd_rva > 0 or dd_size > 0:
                                    data_directories[BinaryFormatInspector.DATA_DIRECTORY_NAMES[idx]] = {
                                        "rva": hex(dd_rva),
                                        "size": dd_size
                                    }
                                dd_offset += 8
                else:
                    if len(opt_bytes) >= 68:
                        (stored_checksum,) = struct.unpack_from("<I", opt_bytes, 64)

            mitigations = {
                "aslr_dynamic_base": bool(dll_chars & BinaryFormatInspector.IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE),
                "high_entropy_64bit_aslr": bool(dll_chars & BinaryFormatInspector.IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA),
                "dep_nx_compat": bool(dll_chars & BinaryFormatInspector.IMAGE_DLLCHARACTERISTICS_NX_COMPAT),
                "control_flow_guard_cfg": bool(dll_chars & BinaryFormatInspector.IMAGE_DLLCHARACTERISTICS_GUARD_CF),
                "no_seh": bool(dll_chars & BinaryFormatInspector.IMAGE_DLLCHARACTERISTICS_NO_SEH),
                "large_address_aware_4gb": bool(characteristics & BinaryFormatInspector.IMAGE_FILE_LARGE_ADDRESS_AWARE),
            }

            # Declared-vs-parsed honesty (cycle 3): a truncated optional
            # header / section table must degrade explicitly, never as a
            # clean parse with silently missing sections.
            parse_warnings: List[str] = []
            if opt_hdr_size and opt_start + opt_hdr_size > file_size:
                parse_warnings.append(
                    f"optional header truncated: declared {opt_hdr_size} "
                    f"bytes at offset {opt_start}, file is {file_size} bytes")
            if num_sections > 96:
                parse_warnings.append(
                    f"section count {num_sections} exceeds cap 96")
            # COFF string table (cycle 7): section names longer than
            # 8 bytes are stored as "/<offset>" into the string table
            # following the COFF symbol table (MinGW .debug_* sections);
            # reporting the raw "/4" disagreed with objdump ground truth.
            coff_strings = b""
            if sym_ptr and num_sym:
                strtab_off = sym_ptr + num_sym * 18
                if 0 < strtab_off + 4 <= file_size:
                    f.seek(strtab_off)
                    raw_sz = f.read(4)
                    if len(raw_sz) == 4:
                        strtab_size = struct.unpack("<I", raw_sz)[0]
                        if 4 <= strtab_size <= file_size - strtab_off:
                            f.seek(strtab_off)
                            coff_strings = f.read(min(strtab_size, 16 * 1024 * 1024))
            sections = []
            f.seek(pe_offset + 24 + opt_hdr_size)
            sec_table_bytes = f.read(min(num_sections, 96) * 40)
            for idx in range(min(num_sections, 96)):
                sec_bytes = sec_table_bytes[idx * 40 : (idx + 1) * 40]
                if len(sec_bytes) < 40:
                    break
                sec_name = sec_bytes[:8].rstrip(b"\x00").replace(b"\x00", b"").decode("latin-1", errors="ignore")
                if sec_name.startswith("/") and sec_name[1:].isdigit() and coff_strings:
                    _off = int(sec_name[1:])
                    if 4 <= _off < len(coff_strings):
                        _end = coff_strings.find(b"\x00", _off)
                        if _end > _off:
                            sec_name = coff_strings[_off:_end].decode("latin-1", errors="ignore")
                vsize, vaddr, raw_size, raw_ptr, _, _, _, _, chars = struct.unpack("<IIIIIIHHI", sec_bytes[8:])

                sec_entropy = 0.0
                sample = b""
                if raw_size > 0 and raw_ptr + raw_size > file_size:
                    parse_warnings.append(
                        f"section {idx} ({sec_name or '?'}) raw range "
                        f"[{raw_ptr}, {raw_ptr + raw_size}) exceeds "
                        f"file size {file_size}")
                if raw_ptr > 0 and raw_size > 0 and raw_ptr + raw_size <= file_size:
                    f.seek(raw_ptr)
                    sample = f.read(min(raw_size, 262144))
                    sec_entropy = round(BinaryFormatInspector.compute_shannon_entropy(sample), 4)

                sections.append({
                    "name": sec_name,
                    "virtual_address": hex(vaddr),
                    "virtual_size": vsize,
                    "raw_offset": raw_ptr,
                    "raw_size": raw_size,
                    "is_executable": bool(chars & BinaryFormatInspector.IMAGE_SCN_MEM_EXECUTE),
                    "is_writable": bool(chars & BinaryFormatInspector.IMAGE_SCN_MEM_WRITE),
                    "shannon_entropy": sec_entropy,
                    "is_likely_packed": None,
                    "high_entropy": sec_entropy > 7.2,
                    "distribution": __import__("binary_patterns").distribution(sample),
                    "characteristics": hex(chars)
                })

            if len(sections) < min(num_sections, 96):
                parse_warnings.append(
                    f"section table truncated: parsed {len(sections)} of "
                    f"{num_sections} declared sections")
            result = {
                "format": "PE",
                "pe_type": pe_type,
                "pe_offset": pe_offset,
                "machine": machine_str,
                "coff_characteristics": hex(characteristics),
                "image_base": hex(image_base),
                "entry_point_rva": hex(entry_point_rva),
                "subsystem": subsystem,
                "stored_checksum": hex(stored_checksum),
                "windows_security_mitigations": mitigations,
                "data_directories": data_directories,
                "sections_count": num_sections,
                "sections_truncated": len(sections) < num_sections,
                "sections": sections,
                "parse_warnings": parse_warnings,
                "sha256": BinaryFormatInspector.compute_sha256(file_path)
            }
            BinaryFormatInspector._apply_flat_span(result, f, file_size)
            ep_file_off = (BinaryFormatInspector.rva_to_offset(result, entry_point_rva)
                           if entry_point_rva else None)
            result["entry_point_file_offset"] = hex(ep_file_off) if ep_file_off is not None else None

            # High-Fidelity Read-Only PE/COFF Directory Analysis
            is_64_bit = (pe_type.startswith("PE32+"))
            result["rich_header"] = BinaryFormatInspector._parse_pe_rich_header(f, pe_offset)
            result["imports"] = BinaryFormatInspector._parse_pe_imports(f, file_size, result, is_64_bit)
            result["exports"] = BinaryFormatInspector._parse_pe_exports(f, file_size, result)
            result["delay_imports"] = BinaryFormatInspector._parse_pe_delay_imports(f, file_size, result, is_64_bit)
            if subsystem == 2 and not characteristics & BinaryFormatInspector.IMAGE_FILE_DLL:
                from security._win32 import open_read
                with open_read(file_path) as _prefix_file:
                    _prefix = _prefix_file.read(min(file_size, 4 * 1024 * 1024))
                result["text_editor_evidence"] = BinaryFormatInspector._text_editor_evidence(
                    result, _prefix, file_size)
            result["debug"] = BinaryFormatInspector._parse_pe_debug(f, file_size, result)
            result["relocations"] = BinaryFormatInspector._parse_pe_relocations(f, file_size, result)
            result["resources"] = BinaryFormatInspector._parse_pe_resources(f, file_size, result)
            result["tls"] = BinaryFormatInspector._parse_pe_tls(f, file_size, result, is_64_bit)
            result["load_config"] = BinaryFormatInspector._parse_pe_load_config(f, file_size, result, is_64_bit)
            result["security_authenticode"] = BinaryFormatInspector._parse_pe_security(f, file_size, result)
            result["clr_metadata"] = BinaryFormatInspector._parse_pe_clr(f, file_size, result)
            result["version_info"] = BinaryFormatInspector._parse_pe_version_info(file_path)

            return result

    @staticmethod
    def _parse_pe_rich_header(f, pe_offset: int) -> Dict[str, Any]:
        if pe_offset <= 0x80 or pe_offset > 65536:
            return {"present": False, "entries": []}
        f.seek(0x80)
        stub = f.read(pe_offset - 0x80)
        rich_idx = stub.find(b"Rich")
        if rich_idx == -1 or rich_idx + 8 > len(stub):
            return {"present": False, "entries": []}
        xor_key_bytes = stub[rich_idx + 4 : rich_idx + 8]
        (xor_key,) = struct.unpack("<I", xor_key_bytes)
        dans_sig = struct.pack("<I", 0x536E6144 ^ xor_key)
        dans_idx = stub.rfind(dans_sig, 0, rich_idx)
        if dans_idx == -1:
            return {"present": False, "entries": []}
        entries = []
        pos = dans_idx + 16
        while pos + 8 <= rich_idx:
            d0, d1 = struct.unpack_from("<II", stub, pos)
            comp_id = d0 ^ xor_key
            count = d1 ^ xor_key
            prod_id = (comp_id >> 16) & 0xFFFF
            build_num = comp_id & 0xFFFF
            entries.append({"prod_id": prod_id, "build_number": build_num, "count": count})
            pos += 8
        return {"present": True, "xor_key": hex(xor_key), "entry_count": len(entries), "entries": entries}

    @staticmethod
    def _parse_pe_tls(f, file_size: int, pe_info: Dict[str, Any], is_64: bool) -> Dict[str, Any]:
        dd = pe_info.get("data_directories", {})
        if "TLSTable" not in dd:
            return {"present": False, "callbacks": []}
        tls_rva = int(dd["TLSTable"]["rva"], 16)
        tls_off = BinaryFormatInspector.rva_to_offset(pe_info, tls_rva)
        if tls_off is None:
            return {"present": True, "callbacks": [], "error": "unmapped_tls_rva"}
        img_base = int(pe_info.get("image_base", "0x0"), 16)
        f.seek(tls_off)
        raw = f.read(40 if is_64 else 24)
        if (is_64 and len(raw) < 32) or (not is_64 and len(raw) < 16):
            return {"present": True, "callbacks": [], "error": "truncated_tls_dir"}
        cb_va = struct.unpack_from("<Q", raw, 24)[0] if is_64 else struct.unpack_from("<I", raw, 12)[0]
        callbacks: List[str] = []
        if cb_va > img_base:
            cb_off = BinaryFormatInspector.rva_to_offset(pe_info, cb_va - img_base)
            if cb_off is not None:
                ptr_sz = 8 if is_64 else 4
                fmt = "<Q" if is_64 else "<I"
                for idx in range(64):
                    if cb_off + idx * ptr_sz + ptr_sz > file_size:
                        break
                    f.seek(cb_off + idx * ptr_sz)
                    (val,) = struct.unpack(fmt, f.read(ptr_sz))
                    if val == 0:
                        break
                    callbacks.append(hex(val))
        return {"present": True, "address_of_callbacks_va": hex(cb_va), "callback_count": len(callbacks), "callbacks": callbacks}

    @staticmethod
    def _parse_pe_load_config(f, file_size: int, pe_info: Dict[str, Any], is_64: bool) -> Dict[str, Any]:
        dd = pe_info.get("data_directories", {})
        if "LoadConfigTable" not in dd:
            return {"present": False}
        lc_rva = int(dd["LoadConfigTable"]["rva"], 16)
        lc_off = BinaryFormatInspector.rva_to_offset(pe_info, lc_rva)
        if lc_off is None or lc_off + 4 > file_size:
            return {"present": True, "error": "unmapped_load_config"}
        f.seek(lc_off)
        raw = f.read(min(256, file_size - lc_off))
        if len(raw) < 4:
            return {"present": True, "error": "truncated_load_config"}
        (struct_size,) = struct.unpack_from("<I", raw, 0)
        info: Dict[str, Any] = {"present": True, "size": struct_size}
        if is_64 and len(raw) >= 96:
            info["security_cookie_va"] = hex(struct.unpack_from("<Q", raw, 88)[0])
            if len(raw) >= 152:
                info["guard_cf_check_va"] = hex(struct.unpack_from("<Q", raw, 112)[0])
                info["guard_cf_function_count"] = struct.unpack_from("<Q", raw, 136)[0]
                info["guard_flags"] = hex(struct.unpack_from("<I", raw, 144)[0])
        elif not is_64 and len(raw) >= 72:
            info["security_cookie_va"] = hex(struct.unpack_from("<I", raw, 60)[0])
            info["seh_handler_table_va"] = hex(struct.unpack_from("<I", raw, 64)[0])
            info["seh_handler_count"] = struct.unpack_from("<I", raw, 68)[0]
            if len(raw) >= 92:
                info["guard_cf_check_va"] = hex(struct.unpack_from("<I", raw, 72)[0])
                info["guard_cf_function_count"] = struct.unpack_from("<I", raw, 84)[0]
                info["guard_flags"] = hex(struct.unpack_from("<I", raw, 88)[0])
        return info

    @staticmethod
    def _parse_pe_security(f, file_size: int, pe_info: Dict[str, Any]) -> Dict[str, Any]:
        dd = pe_info.get("data_directories", {})
        if "CertificateTable" not in dd:
            return {"signed": False}
        # Note: Security directory entry uses a raw FILE OFFSET, not an RVA
        sec_off = int(dd["CertificateTable"]["rva"], 16)
        sec_size = int(dd["CertificateTable"]["size"])
        if sec_off <= 0 or sec_off + 8 > file_size:
            return {"signed": False, "error": "invalid_security_offset"}
        f.seek(sec_off)
        hdr = f.read(8)
        if len(hdr) < 8:
            return {"signed": False, "error": "truncated_win_certificate"}
        dw_len, w_rev, w_type = struct.unpack("<IHH", hdr)
        cert_type_name = {0x0001: "X509", 0x0002: "PKCS_SIGNED_DATA", 0x0003: "RESERVED_1", 0x0004: "TS_STACK_SIGNED"}.get(w_type, hex(w_type))
        return {"signed": True, "file_offset": sec_off, "total_size": sec_size, "dw_length": dw_len, "revision": hex(w_rev), "certificate_type": cert_type_name}

    @staticmethod
    def _parse_pe_clr(f, file_size: int, pe_info: Dict[str, Any]) -> Dict[str, Any]:
        dd = pe_info.get("data_directories", {})
        if "CLRRuntimeHeader" not in dd:
            return {"is_dotnet": False}
        clr_rva = int(dd["CLRRuntimeHeader"]["rva"], 16)
        clr_off = BinaryFormatInspector.rva_to_offset(pe_info, clr_rva)
        if clr_off is None or clr_off + 24 > file_size:
            return {"is_dotnet": True, "error": "unmapped_clr_header"}
        f.seek(clr_off)
        raw = f.read(24)
        if len(raw) < 24:
            return {"is_dotnet": True, "error": "truncated_clr_header"}
        cb, maj, min_v, meta_rva, meta_sz, flags, ep_token = struct.unpack("<IHHIIII", raw)
        return {"is_dotnet": True, "header_size": cb, "runtime_version": f"{maj}.{min_v}", "metadata_rva": hex(meta_rva), "metadata_size": meta_sz, "flags": hex(flags), "entry_point_token": hex(ep_token)}

    @staticmethod
    def _parse_pe_imports(f, file_size: int, pe_info: Dict[str, Any], is_64: bool) -> Dict[str, Any]:
        dd = pe_info.get("data_directories", {})
        if "ImportTable" not in dd:
            return {"imported_dlls_count": 0, "modules": {}}
        import_rva = int(dd["ImportTable"]["rva"], 16)
        import_dir_size = int(dd["ImportTable"].get("size", 0))
        import_off = BinaryFormatInspector.rva_to_offset(pe_info, import_rva)
        if import_off is None or import_off + 20 > file_size:
            return {"imported_dlls_count": 0, "modules": {}}

        max_import_end = min(file_size, import_off + import_dir_size) if import_dir_size > 0 else file_size
        modules = {}
        curr = import_off
        step = 8 if is_64 else 4
        mask = 0x8000000000000000 if is_64 else 0x80000000
        fmt = "<Q" if is_64 else "<I"

        while curr + 20 <= max_import_end and len(modules) < 1024:
            f.seek(curr)
            desc = f.read(20)
            if len(desc) < 20:
                break
            ilt_rva, time_date, forwarder, name_rva, iat_rva = struct.unpack("<IIIII", desc)
            if ilt_rva == 0 and name_rva == 0:
                break
            name_off = BinaryFormatInspector.rva_to_offset(pe_info, name_rva)
            if name_off is not None and 0 <= name_off < file_size:
                f.seek(name_off)
                raw_name = BinaryFormatInspector._read_cstring_at_cursor(f, file_size)
                mod_name = raw_name.decode("latin-1", errors="ignore")

                thunk_rva = ilt_rva if ilt_rva != 0 else iat_rva
                thunk_off = BinaryFormatInspector.rva_to_offset(pe_info, thunk_rva)
                funcs = []
                if thunk_off is not None and 0 <= thunk_off < file_size:
                    t_curr = thunk_off
                    while t_curr + step <= file_size and len(funcs) < 65536:
                        f.seek(t_curr)
                        t_bytes = f.read(step)
                        if len(t_bytes) < step:
                            break
                        val = struct.unpack(fmt, t_bytes)[0]
                        if val == 0:
                            break
                        if val & mask:
                            funcs.append(f"Ordinal_{val & 0xFFFF}")
                        else:
                            ibn_off = BinaryFormatInspector.rva_to_offset(pe_info, val)
                            if ibn_off is not None and 0 <= ibn_off + 2 < file_size:
                                f.seek(ibn_off + 2)
                                raw_fn = BinaryFormatInspector._read_cstring_at_cursor(f, file_size)
                                funcs.append(raw_fn.decode("latin-1", errors="ignore"))
                        t_curr += step
                modules[mod_name] = funcs
            curr += 20
        return {
            "imported_dlls_count": len(modules),
            "modules": modules
        }

    @staticmethod
    def _parse_pe_exports(f, file_size: int, pe_info: Dict[str, Any]) -> Dict[str, Any]:
        dd = pe_info.get("data_directories", {})
        if "ExportTable" not in dd:
            return {"exported_functions_count": 0, "functions": []}
        export_rva = int(dd["ExportTable"]["rva"], 16)
        export_dir_size = int(dd["ExportTable"].get("size", 0))
        export_off = BinaryFormatInspector.rva_to_offset(pe_info, export_rva)
        if export_off is None or export_off + 40 > file_size:
            return {"exported_functions_count": 0, "functions": []}

        f.seek(export_off)
        exp_bytes = f.read(40)
        if len(exp_bytes) < 40:
            return {"exported_functions_count": 0, "functions": []}

        flags, time_date, major, minor, name_rva, ordinal_base, num_funcs, num_names, funcs_rva, names_rva, ordinals_rva = struct.unpack(
            "<IIHHIIIIIII", exp_bytes
        )

        funcs_off = BinaryFormatInspector.rva_to_offset(pe_info, funcs_rva)
        names_off = BinaryFormatInspector.rva_to_offset(pe_info, names_rva)
        ords_off = BinaryFormatInspector.rva_to_offset(pe_info, ordinals_rva)

        exported = []
        named_indices = set()
        if names_off and ords_off and funcs_off:
            for idx in range(min(num_names, 65536)):
                if names_off + (idx + 1) * 4 > file_size or ords_off + (idx + 1) * 2 > file_size:
                    break
                f.seek(names_off + idx * 4)
                fn_name_rva_bytes = f.read(4)
                f.seek(ords_off + idx * 2)
                ord_bytes = f.read(2)
                if len(fn_name_rva_bytes) < 4 or len(ord_bytes) < 2:
                    break
                (fn_name_rva,) = struct.unpack("<I", fn_name_rva_bytes)
                (ord_val,) = struct.unpack("<H", ord_bytes)

                if ord_val >= num_funcs:
                    continue

                named_indices.add(ord_val)

                if funcs_off + (ord_val + 1) * 4 > file_size:
                    continue
                f.seek(funcs_off + ord_val * 4)
                fn_rva_bytes = f.read(4)
                fn_rva = struct.unpack("<I", fn_rva_bytes)[0] if len(fn_rva_bytes) == 4 else 0

                is_forwarded = (export_dir_size > 0 and export_rva <= fn_rva < export_rva + export_dir_size)

                fn_name_off = BinaryFormatInspector.rva_to_offset(pe_info, fn_name_rva)
                fn_name = ""
                if fn_name_off and 0 <= fn_name_off < file_size:
                    f.seek(fn_name_off)
                    raw_fn = BinaryFormatInspector._read_cstring_at_cursor(f, file_size)
                    fn_name = raw_fn.decode("latin-1", errors="ignore")

                exp_entry = {
                    "name": fn_name,
                    "ordinal": ordinal_base + ord_val,
                    "rva": hex(fn_rva),
                    "is_forwarded": is_forwarded
                }
                if is_forwarded:
                    fwd_off = BinaryFormatInspector.rva_to_offset(pe_info, fn_rva)
                    if fwd_off and 0 <= fwd_off < file_size:
                        f.seek(fwd_off)
                        raw_fwd = BinaryFormatInspector._read_cstring_at_cursor(f, file_size)
                        exp_entry["forwarded_to"] = raw_fwd.decode("latin-1", errors="ignore")

                exported.append(exp_entry)

        # Enumerate remaining functions in EAT exported by Ordinal-only
        if funcs_off:
            for ord_val in range(min(num_funcs, 65536)):
                if ord_val in named_indices:
                    continue
                if funcs_off + (ord_val + 1) * 4 > file_size:
                    break
                f.seek(funcs_off + ord_val * 4)
                fn_rva_bytes = f.read(4)
                if len(fn_rva_bytes) < 4:
                    break
                fn_rva = struct.unpack("<I", fn_rva_bytes)[0]
                if fn_rva == 0:
                    continue
                is_forwarded = (export_dir_size > 0 and export_rva <= fn_rva < export_rva + export_dir_size)
                exp_entry = {
                    "name": None,
                    "ordinal": ordinal_base + ord_val,
                    "rva": hex(fn_rva),
                    "is_forwarded": is_forwarded
                }
                if is_forwarded:
                    fwd_off = BinaryFormatInspector.rva_to_offset(pe_info, fn_rva)
                    if fwd_off and 0 <= fwd_off < file_size:
                        f.seek(fwd_off)
                        raw_fwd = BinaryFormatInspector._read_cstring_at_cursor(f, file_size)
                        exp_entry["forwarded_to"] = raw_fwd.decode("latin-1", errors="ignore")
                exported.append(exp_entry)

        return {
            "exported_functions_count": num_funcs,
            "functions": exported
        }

    @staticmethod
    def _parse_pe_delay_imports(f, file_size: int, pe_info: Dict[str, Any], is_64: bool) -> Dict[str, Any]:
        """Parses Microsoft Delay-Load Import Directory (DelayImportDescriptor)."""
        dd = pe_info.get("data_directories", {})
        if "DelayImportDescriptor" not in dd:
            return {"imported_dlls_count": 0, "modules": {}}
        delay_rva = int(dd["DelayImportDescriptor"]["rva"], 16)
        delay_dir_size = int(dd["DelayImportDescriptor"].get("size", 0))
        delay_off = BinaryFormatInspector.rva_to_offset(pe_info, delay_rva)
        if delay_off is None or delay_off + 32 > file_size:
            return {"imported_dlls_count": 0, "modules": {}}

        max_delay_end = min(file_size, delay_off + delay_dir_size) if delay_dir_size > 0 else file_size
        modules = {}
        curr = delay_off
        step = 8 if is_64 else 4
        mask = 0x8000000000000000 if is_64 else 0x80000000
        fmt = "<Q" if is_64 else "<I"

        raw_base = pe_info.get("image_base", 0)
        image_base = int(raw_base, 16) if isinstance(raw_base, str) else int(raw_base or 0)

        while curr + 32 <= max_delay_end and len(modules) < 1024:
            f.seek(curr)
            desc = f.read(32)
            if len(desc) < 32:
                break
            attrs, name_addr, hmod_addr, iat_addr, int_addr, bound_iat_addr, unload_iat_addr, timestamp = struct.unpack(
                "<IIIIIIII", desc
            )
            if name_addr == 0:
                break

            # PE spec (ImgDelayDescr): bit 0 of attrs (dlattrRva = 1) indicates RVA mode.
            # If bit 0 is 0 (legacy MSVC), descriptor fields and thunks are absolute VAs.
            is_rva = bool(attrs & 1)

            def _to_rva(addr_val: int, is_rva: bool = is_rva) -> int:
                if is_rva or addr_val == 0:
                    return addr_val
                if image_base > 0 and addr_val >= image_base:
                    return addr_val - image_base
                return addr_val

            name_rva = _to_rva(name_addr)
            name_off = BinaryFormatInspector.rva_to_offset(pe_info, name_rva)
            if name_off is not None and 0 <= name_off < file_size:
                f.seek(name_off)
                raw_name = BinaryFormatInspector._read_cstring_at_cursor(f, file_size)
                mod_name = raw_name.decode("latin-1", errors="ignore")

                thunk_addr = int_addr if int_addr != 0 else iat_addr
                thunk_rva = _to_rva(thunk_addr)
                thunk_off = BinaryFormatInspector.rva_to_offset(pe_info, thunk_rva)
                funcs = []
                if thunk_off is not None and 0 <= thunk_off < file_size:
                    t_curr = thunk_off
                    while t_curr + step <= file_size and len(funcs) < 65536:
                        f.seek(t_curr)
                        t_bytes = f.read(step)
                        if len(t_bytes) < step:
                            break
                        val = struct.unpack(fmt, t_bytes)[0]
                        if val == 0:
                            break
                        if val & mask:
                            funcs.append(f"Ordinal_{val & 0xFFFF}")
                        else:
                            ibn_rva = _to_rva(val)
                            ibn_off = BinaryFormatInspector.rva_to_offset(pe_info, ibn_rva)
                            if ibn_off is not None and 0 <= ibn_off + 2 < file_size:
                                f.seek(ibn_off + 2)
                                raw_fn = BinaryFormatInspector._read_cstring_at_cursor(f, file_size)
                                funcs.append(raw_fn.decode("latin-1", errors="ignore"))
                        t_curr += step
                modules[mod_name] = funcs
            curr += 32
        return {
            "imported_dlls_count": len(modules),
            "modules": modules
        }

    @staticmethod
    def _parse_pe_debug(f, file_size: int, pe_info: Dict[str, Any]) -> Dict[str, Any]:
        """Parses Microsoft PE Debug Directory (IMAGE_DEBUG_DIRECTORY) and CodeView PDB references."""
        dd = pe_info.get("data_directories", {})
        if "Debug" not in dd:
            return {"has_debug_directory": False, "entries_count": 0, "pdb_path": None, "pdb_guid": None, "pdb_age": None, "types": []}
        debug_rva = int(dd["Debug"]["rva"], 16)
        debug_size = int(dd["Debug"].get("size", 0))
        debug_off = BinaryFormatInspector.rva_to_offset(pe_info, debug_rva)
        if debug_off is None or debug_off >= file_size or debug_size < 28:
            return {"has_debug_directory": False, "entries_count": 0, "pdb_path": None, "pdb_guid": None, "pdb_age": None, "types": []}

        DEBUG_TYPES = {
            0: "UNKNOWN", 1: "COFF", 2: "CODEVIEW", 3: "FPO", 4: "MISC",
            5: "EXCEPTION", 6: "FIXUP", 7: "OMAP_TO_SRC", 8: "OMAP_FROM_SRC",
            9: "BORLAND", 11: "CLSID", 12: "VC_FEATURE", 13: "POGO",
            14: "ILTCG", 15: "MPX", 16: "REPRO", 20: "EX_DLLCHARACTERISTICS"
        }

        num_entries = min(debug_size // 28, 64)
        types_found = []
        pdb_path = None
        pdb_guid = None
        pdb_age = None

        for idx in range(num_entries):
            entry_off = debug_off + idx * 28
            if entry_off + 28 > file_size:
                break
            f.seek(entry_off)
            entry_bytes = f.read(28)
            if len(entry_bytes) < 28:
                break
            _, _, _, _, d_type, size_data, addr_raw, ptr_raw = struct.unpack("<IIHHIIII", entry_bytes)
            type_name = DEBUG_TYPES.get(d_type, f"TYPE_{d_type}")
            types_found.append(type_name)

            if d_type == 2 and size_data >= 24:
                cv_off = ptr_raw if (0 < ptr_raw < file_size) else BinaryFormatInspector.rva_to_offset(pe_info, addr_raw)
                if cv_off and cv_off + 24 <= file_size:
                    f.seek(cv_off)
                    cv_head = f.read(min(size_data, 1024))
                    if cv_head.startswith(b"RSDS") and len(cv_head) >= 24:
                        guid_bytes = cv_head[4:20]
                        d1, d2, d3 = struct.unpack("<IHH", guid_bytes[:8])
                        d4 = guid_bytes[8:16]
                        pdb_guid = f"{{{d1:08X}-{d2:04X}-{d3:04X}-{d4[:2].hex().upper()}-{d4[2:].hex().upper()}}}"
                        (pdb_age,) = struct.unpack("<I", cv_head[20:24])
                        raw_path = cv_head[24:].split(b"\x00")[0]
                        pdb_path = raw_path.decode("utf-8", errors="ignore")

        return {
            "has_debug_directory": True,
            "entries_count": len(types_found),
            "pdb_path": pdb_path,
            "pdb_guid": pdb_guid,
            "pdb_age": pdb_age,
            "types": types_found
        }

    @staticmethod
    def _read_cstring_at_cursor(f, file_size: int, max_len: int = 256) -> bytearray:
        """Reads a NUL-terminated string (max `max_len` bytes) at the current file position."""
        pos = f.tell()
        if pos >= file_size:
            return bytearray()
        data = f.read(min(max_len, file_size - pos))
        nul = data.find(b"\x00")
        return bytearray(data if nul < 0 else data[:nul])

    @staticmethod
    def _parse_pe_relocations(f, file_size: int, pe_info: Dict[str, Any]) -> Dict[str, Any]:
        """Parses Microsoft PE Base Relocation Table (IMAGE_BASE_RELOCATION)."""
        dd = pe_info.get("data_directories", {})
        if "BaseRelocationTable" not in dd:
            return {"has_relocations": False, "blocks_count": 0, "total_relocations": 0, "types": {}}
        reloc_rva = int(dd["BaseRelocationTable"]["rva"], 16)
        reloc_size = int(dd["BaseRelocationTable"].get("size", 0))
        reloc_off = BinaryFormatInspector.rva_to_offset(pe_info, reloc_rva)
        if reloc_off is None or reloc_off >= file_size or reloc_size < 8:
            return {"has_relocations": False, "blocks_count": 0, "total_relocations": 0, "types": {}}

        TYPE_NAMES = {0: "ABSOLUTE", 1: "HIGH", 2: "LOW", 3: "HIGHLOW", 4: "HIGHADJ", 10: "DIR64"}
        curr_off = reloc_off
        end_off = min(file_size, reloc_off + reloc_size)
        blocks = 0
        total_relocs = 0
        type_counts: Dict[str, int] = {}

        while curr_off + 8 <= end_off and blocks < 4096:
            f.seek(curr_off)
            hdr = f.read(8)
            if len(hdr) < 8:
                break
            page_rva, block_size = struct.unpack("<II", hdr)
            if block_size < 8 or curr_off + block_size > end_off:
                break
            num_entries = (block_size - 8) // 2
            entries_bytes = f.read(num_entries * 2)
            usable = min(num_entries, len(entries_bytes) // 2)
            if usable:
                import numpy as _np
                rel_types = _np.frombuffer(entries_bytes, dtype="<u2", count=usable) >> 12
                for rel_type, cnt in zip(*_np.unique(rel_types, return_counts=True)):
                    rel_type, cnt = int(rel_type), int(cnt)
                    tname = TYPE_NAMES.get(rel_type, f"TYPE_{rel_type}")
                    type_counts[tname] = type_counts.get(tname, 0) + cnt
                    if rel_type != 0:
                        total_relocs += cnt
            blocks += 1
            curr_off += block_size

        return {
            "has_relocations": total_relocs > 0,
            "blocks_count": blocks,
            "total_relocations": total_relocs,
            "types": type_counts
        }

    @staticmethod
    def _parse_pe_resources(f, file_size: int, pe_info: Dict[str, Any]) -> Dict[str, Any]:
        """Parses Microsoft PE Resource Directory (IMAGE_RESOURCE_DIRECTORY) root types."""
        dd = pe_info.get("data_directories", {})
        if "ResourceTable" not in dd:
            return {"has_resources": False, "resource_types_count": 0, "resource_types": []}
        res_rva = int(dd["ResourceTable"]["rva"], 16)
        res_size = int(dd["ResourceTable"].get("size", 0))
        res_off = BinaryFormatInspector.rva_to_offset(pe_info, res_rva)
        if res_off is None or res_off >= file_size or res_size < 16:
            return {"has_resources": False, "resource_types_count": 0, "resource_types": []}

        RT_NAMES = {
            1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING",
            7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE",
            12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION", 24: "MANIFEST"
        }

        f.seek(res_off)
        root_hdr = f.read(16)
        if len(root_hdr) < 16:
            return {"has_resources": False, "resource_types_count": 0, "resource_types": []}

        _, _, _, _, num_named, num_ids = struct.unpack("<IIHHHH", root_hdr)
        total_types = min(num_named + num_ids, 256)
        resource_types: List[str] = []

        for idx in range(total_types):
            entry_off = res_off + 16 + idx * 8
            if entry_off + 8 > file_size:
                break
            f.seek(entry_off)
            entry_bytes = f.read(8)
            if len(entry_bytes) < 8:
                break
            name_or_id, _ = struct.unpack("<II", entry_bytes)
            is_string = bool(name_or_id & 0x80000000)
            if is_string:
                name_offset = res_off + (name_or_id & 0x7FFFFFFF)
                if name_offset + 2 <= file_size:
                    f.seek(name_offset)
                    s_len_bytes = f.read(2)
                    if len(s_len_bytes) == 2:
                        (s_len,) = struct.unpack("<H", s_len_bytes)
                        str_bytes = f.read(min(s_len * 2, 128))
                        type_str = str_bytes.decode("utf-16le", errors="ignore")
                        if type_str:
                            resource_types.append(type_str)
            else:
                type_id = name_or_id & 0xFFFF
                resource_types.append(RT_NAMES.get(type_id, f"RT_{type_id}"))

        return {
            "has_resources": len(resource_types) > 0,
            "resource_types_count": len(resource_types),
            "resource_types": resource_types
        }

    @staticmethod
    def _parse_pe_version_info(file_path: str) -> Dict[str, Any]:
        """Extracts official Windows VS_VERSION_INFO / StringFileInfo metadata."""
        info: Dict[str, Any] = {
            "file_version": None,
            "product_version": None,
            "company_name": None,
            "product_name": None,
            "file_description": None,
            "original_filename": None,
            "legal_copyright": None,
        }
        if os.name == "nt":
            try:
                import ctypes
                from ctypes import wintypes
                version_dll = getattr(ctypes.windll, "version", None)
                if version_dll:
                    GetFileVersionInfoSizeW = version_dll.GetFileVersionInfoSizeW
                    GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
                    GetFileVersionInfoSizeW.restype = wintypes.DWORD

                    dummy = wintypes.DWORD(0)
                    size = GetFileVersionInfoSizeW(file_path, ctypes.byref(dummy))
                    if size > 0:
                        buf = ctypes.create_string_buffer(size)
                        GetFileVersionInfoW = version_dll.GetFileVersionInfoW
                        GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID]
                        GetFileVersionInfoW.restype = wintypes.BOOL
                        if GetFileVersionInfoW(file_path, 0, size, buf):
                            VerQueryValueW = version_dll.VerQueryValueW
                            VerQueryValueW.argtypes = [wintypes.LPCVOID, wintypes.LPCWSTR, ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.UINT)]
                            VerQueryValueW.restype = wintypes.BOOL

                            p_trans = wintypes.LPVOID()
                            u_trans_len = wintypes.UINT()
                            trans_pairs = [("0409", "04b0"), ("0409", "04e4"), ("0000", "04b0")]
                            if VerQueryValueW(buf, r"\VarFileInfo\Translation", ctypes.byref(p_trans), ctypes.byref(u_trans_len)):
                                if u_trans_len.value >= 4:
                                    trans_bytes = ctypes.string_at(p_trans.value, u_trans_len.value)
                                    for i in range(0, len(trans_bytes), 4):
                                        if i + 4 <= len(trans_bytes):
                                            lang, cp = struct.unpack("<HH", trans_bytes[i:i+4])
                                            trans_pairs.insert(0, (f"{lang:04x}", f"{cp:04x}"))

                            keys = {
                                "FileVersion": "file_version",
                                "ProductVersion": "product_version",
                                "CompanyName": "company_name",
                                "ProductName": "product_name",
                                "FileDescription": "file_description",
                                "OriginalFilename": "original_filename",
                                "LegalCopyright": "legal_copyright",
                            }
                            for lang, cp in trans_pairs:
                                for k, field in keys.items():
                                    if info[field]:
                                        continue
                                    sub_block = f"\\StringFileInfo\\{lang}{cp}\\{k}"
                                    p_val = wintypes.LPVOID()
                                    u_len = wintypes.UINT()
                                    if VerQueryValueW(buf, sub_block, ctypes.byref(p_val), ctypes.byref(u_len)) and u_len.value > 0:
                                        val_str = ctypes.wstring_at(p_val.value)
                                        if val_str:
                                            info[field] = val_str
            except Exception:
                pass

        # Pure-Python fallback scan for VS_VERSION_INFO StringFileInfo strings (works cross-platform and without version.dll)
        if any(v is None for v in info.values()) and os.path.exists(file_path):
            try:
                with open(file_path, "rb") as f:
                    content = f.read(min(os.path.getsize(file_path), 33554432))
                sig = "VS_VERSION_INFO".encode("utf-16le")
                pos = content.find(sig)
                if pos != -1:
                    keys_map = {
                        "FileVersion": "file_version",
                        "ProductVersion": "product_version",
                        "CompanyName": "company_name",
                        "ProductName": "product_name",
                        "FileDescription": "file_description",
                        "OriginalFilename": "original_filename",
                        "LegalCopyright": "legal_copyright",
                    }
                    for k, field in keys_map.items():
                        if info[field]:
                            continue
                        ksig = (k + "\x00").encode("utf-16le")
                        kpos = content.find(ksig, pos)
                        if kpos != -1 and kpos >= 6:
                            wLength, wValueLength, wType = struct.unpack_from("<HHH", content, kpos - 6)
                            val_start = kpos + len(ksig)
                            offset = val_start - (kpos - 6)
                            if offset % 4 != 0:
                                val_start += (4 - (offset % 4))
                            if val_start + wValueLength * 2 <= len(content):
                                val_bytes = content[val_start : val_start + wValueLength * 2]
                                val_str = val_bytes.decode("utf-16le", errors="ignore").rstrip("\x00").strip()
                                if val_str:
                                    info[field] = val_str
            except Exception:
                pass

        return info

    @staticmethod
    def _parse_elf(file_path: str) -> Dict[str, Any]:
        """Deep zero-dependency ELF inspection, approaching PE depth.

        Bounded reads throughout; malformed or truncated input degrades
        with declared parse_warnings or an explicit error, never a
        traceback and never fabricated fields.
        """
        file_size = os.path.getsize(file_path)
        base = {
            "format": "ELF",
            "size": file_size,
            "sha256": BinaryFormatInspector.compute_sha256(file_path),
        }
        warnings: List[str] = []

        def bounded_read(f, offset: int, size: int) -> bytes:
            if offset < 0 or size < 0 or offset >= file_size:
                return b""
            f.seek(offset)
            return f.read(min(size, file_size - offset))

        def cstr(blob: bytes, offset: int) -> Optional[str]:
            if offset < 0 or offset >= len(blob):
                return None
            end = blob.find(b"\x00", offset)
            if end == -1:
                end = len(blob)
            return blob[offset:end].decode("utf-8", errors="replace")

        with open(file_path, "rb") as f:
            ident = f.read(16)
            if len(ident) < 16 or ident[:4] != b"\x7fELF":
                return {**base, "format": "CORRUPT_ELF", "error": "Truncated or invalid ELF identification."}
            ei_class, ei_data, ei_version = ident[4], ident[5], ident[6]
            ei_osabi = ident[7]
            if ei_class not in (1, 2):
                return {**base, "format": "CORRUPT_ELF", "error": f"Invalid ELF class {ei_class}."}
            if ei_data not in (1, 2):
                return {**base, "format": "CORRUPT_ELF", "error": f"Invalid ELF data encoding {ei_data}."}
            is_64 = ei_class == 2
            endian = "<" if ei_data == 1 else ">"
            base["is_64_bit"] = is_64
            base["endianness"] = "little" if ei_data == 1 else "big"
            base["elf_version"] = ei_version
            base["osabi"] = {0: "System V", 3: "GNU/Linux"}.get(
                ei_osabi, f"OSABI_{ei_osabi}")

            hdr_fmt = endian + ("HHIQQQIHHHHHH" if is_64 else "HHIIIIIHHHHHH")
            hdr_size = struct.calcsize(hdr_fmt)
            hdr = bounded_read(f, 16, hdr_size)
            if len(hdr) < hdr_size:
                return {**base, "format": "CORRUPT_ELF", "error": "Truncated ELF header."}
            (e_type, e_machine, _e_version, e_entry, e_phoff, e_shoff,
             e_flags, _e_ehsize, e_phentsize, e_phnum, e_shentsize,
             e_shnum, e_shstrndx) = struct.unpack(hdr_fmt, hdr)

            machine_str = {
                3: "i386", 62: "x86-64", 40: "ARM", 183: "AArch64",
                243: "RISC-V", 20: "PowerPC", 21: "PowerPC64",
                8: "MIPS", 50: "IA-64", 75: "VAX", 165: "ARC",
            }.get(e_machine, f"Machine_{e_machine}")
            type_str = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN",
                        4: "CORE"}.get(e_type, f"ET_{e_type}")
            base.update({
                "machine": machine_str,
                "elf_type": type_str,
                "entry_point": hex(e_entry),
                "flags": hex(e_flags),
            })

            # --- Section headers (needed for extended numbering too) ---
            shdr_fmt = endian + ("IIQQQQIIQQ" if is_64 else "IIIIIIIIII")
            shdr_size = struct.calcsize(shdr_fmt)

            def read_shdr(index: int):
                if not e_shoff or e_shentsize < shdr_size:
                    return None
                raw = bounded_read(f, e_shoff + index * e_shentsize, shdr_size)
                if len(raw) < shdr_size:
                    return None
                return struct.unpack(shdr_fmt, raw)

            # Extended numbering: real counts live in section header 0.
            if e_shoff and (e_shnum == 0 or e_shstrndx == 0xFFFF
                            or e_phnum == 0xFFFF):
                sh0 = read_shdr(0)
                if sh0:
                    if e_shnum == 0:
                        e_shnum = sh0[5]      # sh_size
                    if e_shstrndx == 0xFFFF:
                        e_shstrndx = sh0[6]   # sh_link
                    if e_phnum == 0xFFFF:
                        e_phnum = sh0[7]      # sh_info
            if e_phnum == 0xFFFF:
                # PN_XNUM with no section header 0 to resolve it.
                e_phnum = 0
            # An escape value resolving to 0 while its table offset is
            # present is inconsistent: declare it instead of silently
            # dropping the whole table (cycle 3: e_phnum=0xFFFF with
            # sh_info=0 lost segments/needed with triage "ok").
            if e_phnum == 0 and e_phoff:
                warnings.append(
                    "program header count is 0 "
                    "but e_phoff is nonzero; segments not parsed")
            if e_shnum == 0 and e_shoff:
                warnings.append(
                    "section count is 0 "
                    "but e_shoff is nonzero; sections not parsed")

            MAX_SECTIONS = 256
            raw_sections = []
            if e_shoff and e_shnum:
                if e_shnum > MAX_SECTIONS:
                    warnings.append(
                        f"section count {e_shnum} exceeds cap {MAX_SECTIONS}")
                for i in range(min(e_shnum, MAX_SECTIONS)):
                    sh = read_shdr(i)
                    if sh is None:
                        warnings.append(f"section header {i} truncated")
                        break
                    raw_sections.append(sh)
            elif e_shoff == 0:
                warnings.append("no section header table")

            shstr = b""
            if 0 <= e_shstrndx < len(raw_sections):
                sh = raw_sections[e_shstrndx]
                shstr = bounded_read(f, sh[4], min(sh[5], 1 << 20))

            SHT_NAMES = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB",
                         4: "RELA", 5: "HASH", 6: "DYNAMIC", 7: "NOTE",
                         8: "NOBITS", 9: "REL", 11: "DYNSYM", 14: "INIT_ARRAY",
                         15: "FINI_ARRAY", 0x6FFFFFF6: "GNU_HASH",
                         0x6FFFFFFE: "VERNEED", 0x6FFFFFFF: "VERSYM"}
            sections = []
            section_by_name = {}
            for sh in raw_sections:
                name = cstr(shstr, sh[0]) or ""
                entropy = 0.0
                if sh[1] != 8 and sh[4] > 0 and sh[5] > 0:  # not NOBITS
                    sample = bounded_read(f, sh[4], min(sh[5], 262144))
                    if sample:
                        entropy = round(
                            BinaryFormatInspector.compute_shannon_entropy(sample), 4)
                entry = {
                    "name": name,
                    "type": SHT_NAMES.get(sh[1], f"SHT_{sh[1]}"),
                    "address": hex(sh[3]),
                    "offset": sh[4],
                    "size": sh[5],
                    "flags": hex(sh[2]),
                    "is_writable": bool(sh[2] & 0x1),
                    "is_alloc": bool(sh[2] & 0x2),
                    "is_executable": bool(sh[2] & 0x4),
                    "shannon_entropy": entropy,
                    "is_likely_packed": None,
                    "high_entropy": entropy > 7.2,
                    "link": sh[6],
                    "entry_size": sh[9],
                }
                sections.append(entry)
                if name and name not in section_by_name:
                    section_by_name[name] = (sh, entry)

            # --- Program headers ---
            phdr_fmt = endian + ("IIQQQQQQ" if is_64 else "IIIIIIII")
            phdr_size = struct.calcsize(phdr_fmt)
            PT_NAMES = {0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP",
                        4: "NOTE", 6: "PHDR", 7: "TLS",
                        0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK",
                        0x6474E552: "GNU_RELRO", 0x6474E553: "GNU_PROPERTY"}
            MAX_PHDRS = 128
            segments = []
            loads = []
            interp = None
            gnu_stack_exec = None
            has_gnu_relro = False
            dynamic_seg = None
            if e_phoff and e_phnum:
                if e_phnum > MAX_PHDRS:
                    warnings.append(
                        f"program header count {e_phnum} exceeds cap {MAX_PHDRS}")
                for i in range(min(e_phnum, MAX_PHDRS)):
                    if e_phentsize < phdr_size:
                        warnings.append("program header entry size too small")
                        break
                    raw = bounded_read(f, e_phoff + i * e_phentsize, phdr_size)
                    if len(raw) < phdr_size:
                        warnings.append(f"program header {i} truncated")
                        break
                    vals = struct.unpack(phdr_fmt, raw)
                    if is_64:
                        p_type, p_flags, p_offset, p_vaddr, _p_paddr, \
                            p_filesz, p_memsz, p_align = vals
                    else:
                        p_type, p_offset, p_vaddr, _p_paddr, p_filesz, \
                            p_memsz, p_flags, p_align = vals
                    seg = {
                        "type": PT_NAMES.get(p_type, f"PT_{p_type:#x}"),
                        "offset": p_offset,
                        "virtual_address": hex(p_vaddr),
                        "file_size": p_filesz,
                        "memory_size": p_memsz,
                        "flags": "".join([
                            "R" if p_flags & 4 else "-",
                            "W" if p_flags & 2 else "-",
                            "X" if p_flags & 1 else "-"]),
                        "align": p_align,
                    }
                    segments.append(seg)
                    if p_type == 1:
                        loads.append((p_offset, p_vaddr, p_filesz))
                    elif p_type == 3:
                        blob = bounded_read(f, p_offset, min(p_filesz, 4096))
                        interp = cstr(blob, 0)
                    elif p_type == 0x6474E551:
                        gnu_stack_exec = bool(p_flags & 1)
                    elif p_type == 0x6474E552:
                        has_gnu_relro = True
                    elif p_type == 2:
                        dynamic_seg = (p_offset, p_filesz)
            elif e_phoff == 0 and e_type in (2, 3):
                warnings.append("no program header table")

            def vaddr_to_offset(vaddr: int) -> Optional[int]:
                for off, va, fsz in loads:
                    if va <= vaddr < va + fsz:
                        return off + (vaddr - va)
                return None

            # --- Dynamic entries ---
            needed_offsets, soname_off = [], None
            rpath_off = runpath_off = None
            dt_strtab = dt_strsz = None
            dt_hash = None
            bind_now = False
            if dynamic_seg:
                dyn_fmt = endian + ("qQ" if is_64 else "iI")
                dyn_size = struct.calcsize(dyn_fmt)
                blob = bounded_read(f, dynamic_seg[0],
                                    min(dynamic_seg[1], 1 << 20))
                for off in range(0, len(blob) - dyn_size + 1, dyn_size):
                    tag, val = struct.unpack_from(dyn_fmt, blob, off)
                    if tag == 0:
                        break
                    elif tag == 1:
                        needed_offsets.append(val)
                    elif tag == 14:
                        soname_off = val
                    elif tag == 15:
                        rpath_off = val
                    elif tag == 29:
                        runpath_off = val
                    elif tag == 5:
                        dt_strtab = val
                    elif tag == 10:
                        dt_strsz = val
                    elif tag == 6:
                        pass  # DT_SYMTAB: address not needed, symbols via DT_HASH/GNU_HASH counts
                    elif tag == 11:
                        pass  # DT_SYMENT: entry size not needed
                    elif tag == 4:
                        dt_hash = val
                    elif tag == 0x6FFFFEF5:
                        pass  # DT_GNU_HASH presence only
                    elif tag == 24:
                        bind_now = True
                    elif tag == 30 and val & 0x8:        # DF_BIND_NOW
                        bind_now = True
                    elif tag == 0x6FFFFFFB and val & 0x1:  # DF_1_NOW
                        bind_now = True

            dynstr = b""
            if dt_strtab is not None:
                off = vaddr_to_offset(dt_strtab)
                if off is not None:
                    dynstr = bounded_read(f, off, min(dt_strsz or 0, 1 << 20))
                elif ".dynstr" in section_by_name:
                    sh = section_by_name[".dynstr"][0]
                    dynstr = bounded_read(f, sh[4], min(sh[5], 1 << 20))
            needed = [cstr(dynstr, o) for o in needed_offsets]
            needed = [n for n in needed if n]
            if len(needed) < len(needed_offsets):
                warnings.append(
                    f"{len(needed_offsets) - len(needed)} DT_NEEDED "
                    "entries unreadable (dynamic string table missing "
                    "or truncated)")

            # --- Symbol counts and canary/fortify evidence ---
            def symbol_names(sec_name: str, cap: int = 8192):
                if sec_name not in section_by_name:
                    return None, [], [], []
                sh = section_by_name[sec_name][0]
                entsize = sh[9] or (24 if is_64 else 16)
                if entsize <= 0:
                    return None, [], [], []
                count = sh[5] // entsize
                str_sh = raw_sections[sh[6]] if 0 <= sh[6] < len(raw_sections) else None
                strtab = bounded_read(f, str_sh[4], min(str_sh[5], 1 << 20)) \
                    if str_sh else b""
                names, defined, undefined = [], [], []
                blob = bounded_read(f, sh[4],
                                    min(sh[5], cap * entsize))
                shndx_off = 6 if is_64 else 14
                for i in range(min(count, cap)):
                    raw = blob[i * entsize:(i + 1) * entsize]
                    if len(raw) < 4:
                        break
                    st_name = struct.unpack_from(endian + "I", raw, 0)[0]
                    nm = cstr(strtab, st_name)
                    if nm:
                        names.append(nm)
                        shndx = (struct.unpack_from(endian + "H", raw, shndx_off)[0]
                                 if len(raw) >= shndx_off + 2 else 0)
                        (defined if shndx != 0 else undefined).append(nm)
                return count, names, defined, undefined

            dynsym_count, dynsym_names, dyn_defined, dyn_undefined = symbol_names(".dynsym")
            symtab_count, _symtab_names, _sd, _su = symbol_names(".symtab")
            if dynsym_count is None and dt_hash is not None:
                off = vaddr_to_offset(dt_hash)
                if off is not None:
                    raw = bounded_read(f, off, 8)
                    if len(raw) == 8:
                        dynsym_count = struct.unpack_from(
                            endian + "II", raw, 0)[1]  # nchain
            canary = any("__stack_chk_fail" in n or "__stack_chk_guard" in n
                         for n in dynsym_names)
            fortify = any(n.endswith("_chk") and "stack_chk" not in n
                          for n in dynsym_names)

            # --- Build ID ---
            build_id = None
            if ".note.gnu.build-id" in section_by_name:
                sh = section_by_name[".note.gnu.build-id"][0]
                blob = bounded_read(f, sh[4], min(sh[5], 4096))
                if len(blob) >= 12:
                    namesz, descsz, ntype = struct.unpack_from(
                        endian + "III", blob, 0)
                    desc_off = 12 + ((namesz + 3) & ~3)
                    if ntype == 3 and desc_off + descsz <= len(blob):
                        build_id = blob[desc_off:desc_off + descsz].hex()

            stripped = ".symtab" not in section_by_name
            relro_level = ("full" if has_gnu_relro and bind_now
                           else "partial" if has_gnu_relro else "none")
            mitigations = {
                "pie": bool(e_type == 3 and interp),
                "nx_stack": bool(gnu_stack_exec is False),
                "relro_partial": bool(has_gnu_relro),
                "relro_full": bool(has_gnu_relro and bind_now),
                "stack_canary": bool(canary),
                "fortify_hint": bool(fortify),
            }
            base.update({
                "interpreter": interp,
                "soname": cstr(dynstr, soname_off) if soname_off is not None else None,
                "needed_libraries": needed[:64],
                "needed_truncated": len(needed) > 64,
                "rpath": cstr(dynstr, rpath_off) if rpath_off is not None else None,
                "runpath": cstr(dynstr, runpath_off) if runpath_off is not None else None,
                "build_id": build_id,
                "is_stripped": stripped,
                "dynsym_count": dynsym_count,
                "exports": dyn_defined[:256],
                "exports_truncated": len(dyn_defined) > 256,
                "imports": dyn_undefined[:256],
                "imports_truncated": len(dyn_undefined) > 256,
                # LD_PRELOAD interposition evidence: a shared object
                # defining libc entry points while importing dlsym is
                # the classic userland-rootkit hook shape. Declared as
                # evidence, not a verdict: legitimate shims exist.
                "libc_interposition_candidates": sorted(
                    set(dyn_defined) & {
                        "open", "open64", "openat", "read", "write", "close",
                        "readdir", "opendir", "stat", "lstat", "fstat",
                        "access", "unlink", "rename", "execve", "system",
                        "getenv", "malloc", "free", "connect", "send",
                        "recv", "getaddrinfo", "ptrace", "kill"}),
                "imports_dlsym": any(n.startswith("dlsym") for n in dyn_undefined),
                "symtab_count": symtab_count,
                "elf_security_mitigations": mitigations,
                "relro_level": relro_level,
                "segments_count": e_phnum,
                "segments_truncated": len(segments) < e_phnum,
                "segments": segments,
                "sections_count": e_shnum,
                "sections_truncated": len(sections) < e_shnum,
                "sections": sections,
                "parse_warnings": warnings,
            })
            return base
