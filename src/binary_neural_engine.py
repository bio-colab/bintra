#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bintra: Windows-First Binary & Program Reverse Engineering Engine.
Provides Deep PE32/PE32+ Inspection & Spatial RVA Mapping, REX-Aware Continuous Deobfuscation,
Cross-Architecture Semantic Function Matching with Transition Bigrams,
Instruction-Boundary Proprioceptive Surgical Binary Patching with Nociceptive Guards,
and Hybrid Binary Dissection (DirectML, WinML, ONNX Runtime, GGUF, TFLite, Safetensors, Entropy).
"""

import sys
import ast
import os
import struct
import zipfile
import mmap
import tempfile
import io
from typing import Dict, Any, List, Tuple, Optional, Union
import numpy as np

from security._win32 import open_read, streaming_file_sha256
from security.file_metadata import file_metadata

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32, CS_ARCH_ARM64, CS_MODE_ARM
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


def _ensure_utf8_stdio() -> None:
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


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

    METADATA_FIELDS = ("file_size", "modified_utc", "created_utc", "sha256")

    @staticmethod
    def inspect(file_path: str, fields: Optional[List[str]] = None) -> Dict[str, Any]:
        """Select metadata without parsing the file or verifying signatures."""
        if fields is not None and (
            not isinstance(fields, list) or not fields
            or any(key not in BinaryFormatInspector.METADATA_FIELDS for key in fields)
        ):
            raise ValueError(f"fields must be a non-empty list drawn from {BinaryFormatInspector.METADATA_FIELDS}")
        try:
            info = os.stat(file_path)
        except FileNotFoundError:
            if fields is not None:
                raise
            return {
                "format": "FILE_NOT_FOUND",
                "error": f"Target file does not exist: {file_path}",
                "file_path": file_path
            }
        metadata = file_metadata(info)
        if fields is not None:
            if "sha256" in fields:
                metadata["sha256"] = BinaryFormatInspector.compute_sha256(file_path)
            return {key: metadata[key] for key in fields}
        return {**BinaryFormatInspector._inspect_contents(file_path, info.st_size), **metadata}

    @staticmethod
    def _inspect_contents(file_path: str, size: int) -> Dict[str, Any]:
        if size == 0:
            return {
                "format": "EMPTY_FILE",
                "size": 0,
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "error": "File is empty (0 bytes)."
            }
        with open_read(file_path) as f:
            magic = f.read(4)

        if magic.startswith(b"MZ"):
            return BinaryFormatInspector._parse_pe(file_path)
        elif magic.startswith(b"\x7fELF"):
            return BinaryFormatInspector._parse_elf(file_path)
        elif BinaryFormatInspector._is_python_source(file_path):
            return BinaryFormatInspector._parse_python(file_path)
        else:
            return {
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
                    mod = node.module or ""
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
            "functions_count": len(functions),
            "classes_count": len(classes),
            "top_level_symbols": sorted(set(classes + functions))[:50],
            "ast_security_flags": sorted(security_flags),
        }

    @staticmethod
    def compute_sha256(file_path: str) -> str:
        return streaming_file_sha256(file_path)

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

            sections = []
            f.seek(pe_offset + 24 + opt_hdr_size)
            sec_table_bytes = f.read(min(num_sections, 96) * 40)
            for idx in range(min(num_sections, 96)):
                sec_bytes = sec_table_bytes[idx * 40 : (idx + 1) * 40]
                if len(sec_bytes) < 40:
                    break
                sec_name = sec_bytes[:8].rstrip(b"\x00").replace(b"\x00", b"").decode("latin-1", errors="ignore")
                vsize, vaddr, raw_size, raw_ptr, _, _, _, _, chars = struct.unpack("<IIIIIIHHI", sec_bytes[8:])

                sec_entropy = 0.0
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
                    "is_likely_packed": sec_entropy > 7.2,
                    "characteristics": hex(chars)
                })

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
                "sections_truncated": num_sections > 96,
                "sections": sections,
                "sha256": BinaryFormatInspector.compute_sha256(file_path)
            }
            # A sectionless, low-alignment image can map file bytes directly.
            # Bound the inference to file-backed bytes, never the zero-filled tail.
            if (num_sections == 0 and machine == 0x14C and opt_hdr_size >= 2
                    and len(opt_bytes) >= max(96, opt_hdr_size) and opt_magic == 0x10B):
                alignment, file_alignment = struct.unpack_from("<II", opt_bytes, 32)
                image_size, headers_size = struct.unpack_from("<II", opt_bytes, 56)
                if (0 < alignment < 4096 and alignment == file_alignment
                        and alignment & (alignment - 1) == 0
                        and opt_start + opt_hdr_size <= headers_size <= file_size <= image_size
                        and headers_size % alignment == 0):
                    result["flat_file_span"] = file_size
                    result["address_mapping"] = "INFERRED_FLAT_PE32"
            ep_file_off = BinaryFormatInspector.rva_to_offset(result, entry_point_rva) if entry_point_rva else None
            result["entry_point_file_offset"] = hex(ep_file_off) if ep_file_off is not None else None

            # High-Fidelity Read-Only PE/COFF Directory Analysis
            is_64_bit = (pe_type.startswith("PE32+"))
            result["rich_header"] = BinaryFormatInspector._parse_pe_rich_header(f, pe_offset)
            result["imports"] = BinaryFormatInspector._parse_pe_imports(f, file_size, result, is_64_bit)
            result["exports"] = BinaryFormatInspector._parse_pe_exports(f, file_size, result)
            result["delay_imports"] = BinaryFormatInspector._parse_pe_delay_imports(f, file_size, result, is_64_bit)
            result["debug"] = BinaryFormatInspector._parse_pe_debug(f, file_size, result)
            result["relocations"] = BinaryFormatInspector._parse_pe_relocations(f, file_size, result)
            result["resources"] = BinaryFormatInspector._parse_pe_resources(f, file_size, result)
            result["tls"] = BinaryFormatInspector._parse_pe_tls(f, file_size, result, is_64_bit)
            result["load_config"] = BinaryFormatInspector._parse_pe_load_config(f, file_size, result, is_64_bit)
            result["security_authenticode"] = BinaryFormatInspector._parse_pe_security(f, file_size, result)
            result["clr_metadata"] = BinaryFormatInspector._parse_pe_clr(f, file_size, result)
            result["version_info"] = BinaryFormatInspector._parse_pe_version_info(file_path)
            if subsystem == 2 and not characteristics & BinaryFormatInspector.IMAGE_FILE_DLL:
                f.seek(0)
                result["text_editor_evidence"] = BinaryFormatInspector._text_editor_evidence(
                    result, f.read(min(file_size, 4 * 1024 * 1024)), file_size)


            return result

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
        with open(file_path, "rb") as f:
            ident = f.read(16)
            is_64 = ident[4] == 2
            endian = "<" if ident[5] == 1 else ">"

            f.seek(16)
            hdr_bytes = f.read(48 if is_64 else 36)
            e_type, e_machine = struct.unpack(endian + "HH", hdr_bytes[:4])

            machine_str = {
                3: "i386",
                62: "x86-64",
                40: "ARM",
                183: "AArch64",
                243: "RISC-V"
            }.get(e_machine, f"Machine_{e_machine}")

            return {
                "format": "ELF",
                "is_64_bit": is_64,
                "machine": machine_str,
                "sha256": BinaryFormatInspector.compute_sha256(file_path)
            }


class ContinuousDeobfuscator:
    """
    Exploratory Smell, Discriminative Taste & Sense of Rhythm:
    Recovers control flow graphs from flattened dispatcher loops and REX-aware opaque predicates.
    """

    X86_REGS_32_64 = [
        "EAX/RAX", "ECX/RCX", "EDX/RDX", "EBX/RBX",
        "ESP/RSP", "EBP/RBP", "ESI/RSI", "EDI/RDI",
        "R8D/R8", "R9D/R9", "R10D/R10", "R11D/R11",
        "R12D/R12", "R13D/R13", "R14D/R14", "R15D/R15"
    ]

    @staticmethod
    def is_register_zeroing(
        b0: int,
        b1: int,
        rex_prefix: Optional[int] = None
    ) -> Tuple[bool, Optional[str]]:
        """
        Strictly verifies if an instruction zeroes a register (full_reg == full_rm with Mod=11).
        Correctly accounts for x86-64 REX.R and REX.B extension bits so 'xor r8, rax' (49 31 C0)
        is NEVER falsely classified as register zeroing.
        """
        if b0 in (0x31, 0x33, 0x29, 0x2B):
            mod = (b1 >> 6) & 3
            reg = (b1 >> 3) & 7
            rm = b1 & 7
            if rex_prefix is not None and 0x40 <= rex_prefix <= 0x4F:
                rex_r = (rex_prefix >> 2) & 1
                rex_b = rex_prefix & 1
                full_reg = (rex_r << 3) | reg
                full_rm = (rex_b << 3) | rm
            else:
                full_reg = reg
                full_rm = rm

            if mod == 3 and full_reg == full_rm:
                op = "XOR" if b0 in (0x31, 0x33) else "SUB"
                reg_name = ContinuousDeobfuscator.X86_REGS_32_64[full_reg]
                return True, f"{op} {reg_name}, {reg_name}"
        return False, None

    @staticmethod
    def analyze_opaque_predicates(
        code_bytes: bytes,
        is_64bit: Optional[bool] = None
    ) -> List[Dict[str, Any]]:
        """Identifies genuine algebraic zeroing predicates with strict instruction-boundary disassembly."""
        findings = []

        if HAS_CAPSTONE:
            try:
                if is_64bit is True:
                    mode = CS_MODE_64
                elif is_64bit is False:
                    mode = CS_MODE_32
                else:
                    # Auto-detect architecture: REX.W or 64-bit prefixes vs 32-bit markers
                    has_rex_w = (b"\x48\x89" in code_bytes or b"\x48\x8b" in code_bytes or b"\x48\x83" in code_bytes or b"\x48\x31" in code_bytes)
                    has_32_markers = (b"\x55\x8b\xec" in code_bytes or b"\x56\x8b\xf1" in code_bytes or b"\x64\xa1\x00\x00\x00\x00" in code_bytes)
                    if has_rex_w:
                        mode = CS_MODE_64
                    elif has_32_markers:
                        mode = CS_MODE_32
                    else:
                        mode = CS_MODE_64

                md = Cs(CS_ARCH_X86, mode)
                instructions = []
                cur_off = 0
                n_bytes = len(code_bytes)
                while cur_off < n_bytes:
                    chunk = code_bytes[cur_off:cur_off + 65536]
                    chunk_insns = list(md.disasm(chunk, cur_off))
                    if chunk_insns:
                        instructions.extend(chunk_insns)
                        last_insn = chunk_insns[-1]
                        next_off = last_insn.address + last_insn.size
                        cur_off = next_off if next_off > cur_off else cur_off + 1
                    else:
                        cur_off += 1

                for idx, insn in enumerate(instructions):
                    m = insn.mnemonic.lower()
                    ops = [op.strip() for op in insn.op_str.lower().split(",")]

                    is_zero = False
                    desc = None
                    if m in ("xor", "sub") and len(ops) == 2 and ops[0] == ops[1] and ops[0]:
                        is_zero = True
                        desc = f"{m.upper()} {ops[0].upper()}, {ops[1].upper()}"

                    if is_zero:
                        # Look ahead through flag-safe instructions (mov, movzx, movsx, movsxd, lea, nop)
                        for next_idx in range(idx + 1, min(idx + 4, len(instructions))):
                            next_insn = instructions[next_idx]
                            next_m = next_insn.mnemonic.lower()
                            if next_m in ("jz", "je", "jnz", "jne"):
                                total_len = (next_insn.address + next_insn.size) - insn.address
                                if next_m in ("jz", "je"):
                                    findings.append({
                                        "type": "OPAQUE_PREDICATE_ALWAYS_TRUE",
                                        "offset": insn.address,
                                        "length": total_len,
                                        "zeroing_instruction": desc,
                                        "jump_type": f"{next_m.upper()} (Zero Flag set by zeroing)",
                                        "description": f"{desc} guarantees ZF=1. {next_m.upper()} is ALWAYS taken. Fallthrough branch is dead code.",
                                        "target_rel_offset": next_insn.op_str,
                                        "suggested_simplification": f"JMP to target ({next_insn.op_str}) or NOP fallthrough"
                                    })
                                else:
                                    findings.append({
                                        "type": "OPAQUE_PREDICATE_ALWAYS_FALSE",
                                        "offset": insn.address,
                                        "length": total_len,
                                        "zeroing_instruction": desc,
                                        "jump_type": f"{next_m.upper()} (Zero Flag set by zeroing)",
                                        "description": f"{desc} guarantees ZF=1. {next_m.upper()} is NEVER taken. Jump target is dead code.",
                                        "target_rel_offset": next_insn.op_str,
                                        "suggested_simplification": f"Replace {next_m.upper()} with NOPs"
                                    })
                                break
                            elif next_m in ("mov", "movzx", "movsx", "movsxd", "lea", "nop"):
                                continue
                            else:
                                break
                return findings
            except Exception:
                pass

        # Fallback linear scanner
        i = 0
        n = len(code_bytes)
        while i < n - 3:
            rex_prefix: Optional[int] = None
            insn_start = i
            if 0x40 <= code_bytes[i] <= 0x4F and i + 2 < n:
                rex_prefix = code_bytes[i]
                op_idx = i + 1
            else:
                op_idx = i

            if op_idx + 1 >= n:
                break

            prefix_len = 1 if rex_prefix is not None else 0
            b0 = code_bytes[op_idx]
            b1 = code_bytes[op_idx + 1]
            is_arith = b0 in (0x31, 0x33, 0x29, 0x2B)
            insn_len = prefix_len + 2

            is_zero, desc = ContinuousDeobfuscator.is_register_zeroing(
                b0, b1, rex_prefix=rex_prefix
            )
            if is_zero:
                # Lookahead through flag-preserving instructions (NOP, MOV)
                cur_pos = op_idx + 2
                lookahead_steps = 0
                found_jcc = False
                while cur_pos < n and lookahead_steps < 3:
                    b_cur = code_bytes[cur_pos]
                    if b_cur == 0x90:  # NOP
                        cur_pos += 1
                        lookahead_steps += 1
                        continue
                    elif 0xB8 <= b_cur <= 0xBF and cur_pos + 5 <= n:  # MOV reg32, imm32
                        cur_pos += 5
                        lookahead_steps += 1
                        continue
                    elif b_cur in (0x89, 0x8B) and cur_pos + 2 <= n:  # MOV reg, reg (Mod=11)
                        if (code_bytes[cur_pos + 1] >> 6) == 3:
                            cur_pos += 2
                            lookahead_steps += 1
                            continue
                        break
                    elif b_cur == 0x74 and cur_pos + 1 < n:  # JZ / JE rel8
                        offset = struct.unpack("b", bytes([code_bytes[cur_pos + 1]]))[0]
                        total_len = (cur_pos + 2) - insn_start
                        findings.append({
                            "type": "OPAQUE_PREDICATE_ALWAYS_TRUE",
                            "offset": insn_start,
                            "length": total_len,
                            "zeroing_instruction": desc,
                            "jump_type": "JZ (Zero Flag set by zeroing)",
                            "description": f"{desc} guarantees ZF=1. JZ is ALWAYS taken. Fallthrough branch is dead code.",
                            "target_rel_offset": offset,
                            "suggested_simplification": f"JMP to target offset (+{offset}) or NOP fallthrough"
                        })
                        i = cur_pos + 2
                        found_jcc = True
                        break
                    elif b_cur == 0x75 and cur_pos + 1 < n:  # JNZ / JNE rel8
                        total_len = (cur_pos + 2) - insn_start
                        findings.append({
                            "type": "OPAQUE_PREDICATE_ALWAYS_FALSE",
                            "offset": insn_start,
                            "length": total_len,
                            "zeroing_instruction": desc,
                            "jump_type": "JNZ (Zero Flag set by zeroing)",
                            "description": f"{desc} guarantees ZF=1. JNZ is NEVER taken. Jump target is dead code.",
                            "suggested_simplification": "Replace JNZ with 2x NOP (0x90)"
                        })
                        i = cur_pos + 2
                        found_jcc = True
                        break
                    elif b_cur == 0x0F and cur_pos + 5 <= n and code_bytes[cur_pos + 1] in (0x84, 0x85):
                        is_jz = (code_bytes[cur_pos + 1] == 0x84)
                        rel32 = struct.unpack("<i", code_bytes[cur_pos + 2:cur_pos + 6])[0]
                        total_len = (cur_pos + 6) - insn_start
                        jname = "JZ" if is_jz else "JNZ"
                        ttype = "OPAQUE_PREDICATE_ALWAYS_TRUE" if is_jz else "OPAQUE_PREDICATE_ALWAYS_FALSE"
                        findings.append({
                            "type": ttype,
                            "offset": insn_start,
                            "length": total_len,
                            "zeroing_instruction": desc,
                            "jump_type": f"{jname} (Zero Flag set by zeroing)",
                            "description": f"{desc} guarantees ZF=1. {jname} is {'ALWAYS' if is_jz else 'NEVER'} taken. {'Fallthrough branch' if is_jz else 'Jump target'} is dead code.",
                            "target_rel_offset": rel32,
                            "suggested_simplification": f"JMP to target offset (+{rel32}) or NOP fallthrough" if is_jz else f"Replace {jname} with 6x NOP (0x90)"
                        })
                        i = cur_pos + 6
                        found_jcc = True
                        break
                    else:
                        break

                if found_jcc:
                    continue

            # Advance by instruction length if valid arithmetic instruction was inspected, avoiding misaligned rescan
            if is_arith:
                i = insn_start + insn_len
            else:
                i += 1

        return findings

    @staticmethod
    def detect_control_flow_flattening(
        code_bytes: bytes,
        is_64bit: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Detects Control Flow Flattening (CFF) dispatcher loops and measures rhythmic cadence.
        Uses Capstone instruction-boundary decoding when available so immediate/displacement
        operands inside multi-byte instructions cannot mimic opcodes.
        """
        state_comparisons = []
        state_assignments = []

        n = len(code_bytes)
        if is_64bit is None:
            # Infer x64 only when clear 64-bit REX.W stack/frame idioms outweigh 32-bit EBP prologues
            x64_hints = code_bytes.count(b"\x48\x83\xEC") + code_bytes.count(b"\x48\x89\x5C\x24") + code_bytes.count(b"\x48\x8B")
            x86_hints = code_bytes.count(b"\x55\x8B\xEC") + code_bytes.count(b"\x8B\xFF\x55\x8B\xEC")
            effective_64 = (x64_hints > x86_hints * 2 and x64_hints >= 4)
        else:
            effective_64 = bool(is_64bit)

        def _match_at(i: int, avail: int) -> int:
            # 1. 32-bit EBP Frame Pointer: CMP [ebp+disp8], imm32 (81 7D disp8 imm32)
            if avail >= 7 and i + 6 < n and code_bytes[i] == 0x81 and code_bytes[i + 1] == 0x7D:
                imm = struct.unpack("<I", code_bytes[i + 3:i + 7])[0]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "stack_var_offset": code_bytes[i + 2],
                    "mechanism": "EBP_DISP8_CMP32",
                })
                return 7
            # 2. 32-bit EBP Frame Pointer: CMP [ebp+disp8], imm8 (83 7D disp8 imm8)
            if avail >= 4 and i + 3 < n and code_bytes[i] == 0x83 and code_bytes[i + 1] == 0x7D:
                imm = code_bytes[i + 3]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "stack_var_offset": code_bytes[i + 2],
                    "mechanism": "EBP_DISP8_CMP8",
                })
                return 4
            # 3. 32-bit EBP Frame Pointer: MOV [ebp+disp8], imm32 (C7 45 disp8 imm32)
            if avail >= 7 and i + 6 < n and code_bytes[i] == 0xC7 and code_bytes[i + 1] == 0x45:
                imm = struct.unpack("<I", code_bytes[i + 3:i + 7])[0]
                state_assignments.append({
                    "offset": i,
                    "target_state": hex(imm),
                    "stack_var_offset": code_bytes[i + 2],
                    "mechanism": "EBP_DISP8_MOV32",
                })
                return 7
            # 4. 64-bit RSP Stack Pointer: CMP [rsp+disp8], imm32 (81 7C 24 disp8 imm32)
            if avail >= 8 and i + 7 < n and code_bytes[i] == 0x81 and code_bytes[i + 1] == 0x7C and code_bytes[i + 2] == 0x24:
                imm = struct.unpack("<I", code_bytes[i + 4:i + 8])[0]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "stack_var_offset": code_bytes[i + 3],
                    "mechanism": "RSP_DISP8_CMP32",
                })
                return 8
            # 5. 64-bit RSP Stack Pointer: CMP [rsp+disp8], imm8 (83 7C 24 disp8 imm8)
            if avail >= 5 and i + 4 < n and code_bytes[i] == 0x83 and code_bytes[i + 1] == 0x7C and code_bytes[i + 2] == 0x24:
                imm = code_bytes[i + 4]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "stack_var_offset": code_bytes[i + 3],
                    "mechanism": "RSP_DISP8_CMP8",
                })
                return 5
            # 6. 64-bit RSP Stack Pointer: MOV [rsp+disp8], imm32 (C7 44 24 disp8 imm32)
            if avail >= 8 and i + 7 < n and code_bytes[i] == 0xC7 and code_bytes[i + 1] == 0x44 and code_bytes[i + 2] == 0x24:
                imm = struct.unpack("<I", code_bytes[i + 4:i + 8])[0]
                state_assignments.append({
                    "offset": i,
                    "target_state": hex(imm),
                    "stack_var_offset": code_bytes[i + 3],
                    "mechanism": "RSP_DISP8_MOV32",
                })
                return 8
            # 7. Register state variable: CMP reg32, imm32 (81 F8..FF imm32)
            if avail >= 6 and i + 5 < n and code_bytes[i] == 0x81 and 0xF8 <= code_bytes[i + 1] <= 0xFF:
                imm = struct.unpack("<I", code_bytes[i + 2:i + 6])[0]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "register_id": code_bytes[i + 1] - 0xF8,
                    "mechanism": "REG_CMP32",
                })
                return 6
            # 8. Register state variable: CMP reg32, imm8 (83 F8..FF imm8)
            if avail >= 3 and i + 2 < n and code_bytes[i] == 0x83 and 0xF8 <= code_bytes[i + 1] <= 0xFF:
                imm = code_bytes[i + 2]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "register_id": code_bytes[i + 1] - 0xF8,
                    "mechanism": "REG_CMP8",
                })
                return 3
            # 9. Register state assignment: MOV reg32, imm32 (B8..BF imm32)
            if avail >= 5 and i + 4 < n and 0xB8 <= code_bytes[i] <= 0xBF:
                imm = struct.unpack("<I", code_bytes[i + 1:i + 5])[0]
                state_assignments.append({
                    "offset": i,
                    "target_state": hex(imm),
                    "register_id": code_bytes[i] - 0xB8,
                    "mechanism": "REG_MOV32",
                })
                return 5
            return 1

        if HAS_CAPSTONE:
            md = Cs(CS_ARCH_X86, CS_MODE_64 if effective_64 else CS_MODE_32)
            pos = 0
            mv = memoryview(code_bytes)
            while pos < n - 2:
                decoded_any = False
                for ins_addr, ins_size, _mnem, _op in md.disasm_lite(mv[pos:], pos):
                    decoded_any = True
                    _match_at(ins_addr, ins_size)
                    pos = ins_addr + ins_size
                if not decoded_any:
                    pos += 1
        else:
            i = 0
            while i < n - 3:
                i += _match_at(i, n - i)

        # Noise / entropy rejection: random bytes or compressed payload cannot be CFF
        ent = BinaryFormatInspector.compute_shannon_entropy(code_bytes)
        if len(code_bytes) >= 512 and ent >= 7.4:
            return {
                "has_control_flow_flattening": False,
                "dispatcher_comparisons_count": 0,
                "state_transitions_count": 0,
                "dispatcher_cadence_regularity": 0.0,
                "detected_state_states": [],
                "unflattening_strategy": "Control flow appears canonical/unflattened (high entropy data/noise)."
            }

        # Genuine CFF requires comparisons and assignments to cluster on the SAME state variable location
        def _resolve_var_identity(entry: dict) -> tuple:
            mech = entry.get("mechanism", "")
            if "EBP" in mech:
                return ("ebp", entry.get("stack_var_offset"))
            elif "RSP" in mech:
                return ("rsp", entry.get("stack_var_offset"))
            elif "REG" in mech:
                return ("reg", entry.get("register_id"))
            return ("unknown", None)

        def _same_function_region(off_a: int, off_b: int) -> bool:
            lo, hi = (off_a, off_b) if off_a <= off_b else (off_b, off_a)
            return code_bytes.find(b"\xCC\xCC", lo, hi) == -1

        cmps_by_var_entries: Dict[tuple, List[dict]] = {}
        for c in state_comparisons:
            key = _resolve_var_identity(c)
            if key[0] != "unknown":
                cmps_by_var_entries.setdefault(key, []).append(c)

        assigns_by_var_entries: Dict[tuple, List[dict]] = {}
        for a in state_assignments:
            key = _resolve_var_identity(a)
            if key[0] != "unknown":
                assigns_by_var_entries.setdefault(key, []).append(a)

        has_cff = False
        detected_states = set()
        best_cadence = 0.0

        for var_key, entries in cmps_by_var_entries.items():
            if len(entries) < 3:
                continue
            sorted_entries = sorted(entries, key=lambda e: e["offset"])
            # O(N) two-pointer sliding window to find localized dispatcher loop within 1024 bytes
            right = 0
            for left in range(len(sorted_entries)):
                limit = sorted_entries[left]["offset"] + 1024
                while right < len(sorted_entries) and sorted_entries[right]["offset"] <= limit:
                    right += 1
                window_entries = sorted_entries[left:right]
                # Keep only comparisons within the same function segment as window_entries[0]
                if len(window_entries) >= 3 and not _same_function_region(window_entries[0]["offset"], window_entries[-1]["offset"]):
                    continue
                win_states = {e["state_value"] for e in window_entries}
                if len(win_states) >= 3:
                    win_offsets = [e["offset"] for e in window_entries]
                    intervals = np.diff(win_offsets).astype(np.float32)
                    if len(intervals) >= 2:
                        mean_int = float(np.mean(intervals))
                        std_int = float(np.std(intervals))
                        reg = float(1.0 / (1.0 + (std_int / max(mean_int, 1.0))))
                        best_cadence = max(best_cadence, reg)

                        var_assign_entries = assigns_by_var_entries.get(var_key, [])
                        assign_radius = 512 if var_key[0] == "reg" else 2048
                        nearby_assign_entries = [
                            ae for ae in var_assign_entries
                            if (abs(ae["offset"] - win_offsets[0]) <= assign_radius or abs(ae["offset"] - win_offsets[-1]) <= assign_radius)
                            and _same_function_region(ae["offset"], win_offsets[0])
                        ]
                        min_nearby = 3
                        if len(nearby_assign_entries) >= min_nearby and reg >= 0.35:
                            if var_key[0] == "reg":
                                # Avoid MSVC CRT / switch boolean / accumulator reuse false positives on volatile registers:
                                # ignore trivial boolean {0, 1} return idioms unless real non-boolean state constants cycle.
                                cmp_ints = {int(s, 16) for s in win_states}
                                assign_ints = {int(ae["target_state"], 16) for ae in nearby_assign_entries}
                                non_trivial_overlap = (cmp_ints & assign_ints) - {0, 1}
                                win_span = win_offsets[-1] - win_offsets[0]
                                cmp32_cnt = sum(1 for e in window_entries if e.get("mechanism") == "REG_CMP32")
                                tight_dispatcher = (win_span <= 192 and cmp32_cnt >= 2 and len(non_trivial_overlap) >= 1)
                                feedback_loop = (len(non_trivial_overlap) >= 2)
                                if not (len(assign_ints) >= 2 and (tight_dispatcher or feedback_loop)):
                                    continue
                            has_cff = True
                            for ws in win_states:
                                detected_states.add(ws)
                            break
                if has_cff:
                    break
            if has_cff:
                break

        # Fallback cadence computation for overall rhythm reporting
        if best_cadence > 0.0:
            cadence_regularity = best_cadence
        else:
            cmp_offsets = [c["offset"] for c in state_comparisons]
            if len(cmp_offsets) >= 2:
                intervals = np.diff(cmp_offsets).astype(np.float32)
                mean_interval = float(np.mean(intervals))
                std_interval = float(np.std(intervals))
                cadence_regularity = float(1.0 / (1.0 + (std_interval / max(mean_interval, 1.0))))
            else:
                cadence_regularity = 0.0


        return {
            "has_control_flow_flattening": has_cff,
            "dispatcher_comparisons_count": len(state_comparisons),
            "state_transitions_count": len(state_assignments),
            "dispatcher_cadence_regularity": round(cadence_regularity, 4),
            "detected_state_states": sorted(list(set(c["state_value"] for c in state_comparisons))),
            "unflattening_strategy": (
                "Trace state variable assignments to rebuild sequential basic block graph."
                if has_cff else "Control flow appears canonical/unflattened."
            )
        }

    @staticmethod
    def deobfuscate_cfg(
        code_bytes: bytes,
        is_64bit: Optional[bool] = None
    ) -> Dict[str, Any]:
        predicates = ContinuousDeobfuscator.analyze_opaque_predicates(code_bytes, is_64bit=is_64bit)
        cff_analysis = ContinuousDeobfuscator.detect_control_flow_flattening(code_bytes, is_64bit=is_64bit)
        dead_bytes = sum(p["length"] for p in predicates)
        return {
            "total_bytes_analyzed": len(code_bytes),
            "opaque_predicates_detected": len(predicates),
            "dead_instruction_bytes": dead_bytes,
            "predicates": predicates,
            "control_flow_flattening": cff_analysis,
            "complexity_reduction_percentage": round((dead_bytes / max(len(code_bytes), 1)) * 100, 2)
        }

    @staticmethod
    def extract_x86_functions(code_bytes: bytes, base_rva: int = 0) -> Dict[str, Any]:
        """
        Exhaustively extracts 32-bit x86 function prologues across executable machine code.
        Recovers standard EBP frames, SEH/EH frames, __thiscall register loads,
        Frame-Pointer Omitted (FPO) stack reservations, and __fastcall.
        """
        n = len(code_bytes)
        functions: Dict[int, str] = {}

        def _is_boundary(idx: int) -> bool:
            if idx == 0:
                return True
            prev = code_bytes[idx - 1]
            if prev in (0xCC, 0x90, 0xC3):
                return True
            if idx >= 3 and code_bytes[idx - 3] == 0xC2:
                return True
            return False

        # Pass 1: Standard EBP frames
        pos = 0
        while pos < n - 2:
            idx = code_bytes.find(b"\x55\x8b\xec", pos)
            if idx == -1:
                break
            sub = code_bytes[idx:idx + 24]
            cat = "STANDARD_EBP"
            if b"\x89\x4d\xfc" in sub or b"\x89\x4d\xf8" in sub or b"\x8b\xf1" in sub or b"\x51" in sub[3:6]:
                cat = "THISCALL_EBP"
            if (b"\x89\x4d" in sub and b"\x89\x55" in sub) or (b"\x8b\xf1" in sub and b"\x8b\xfa" in sub):
                cat = "FASTCALL_EBP"
            functions[idx] = cat
            pos = idx + 3

        # Pass 2: SEH / EH frames (push -1; push handler; mov eax, fs:[0])
        pos = 0
        while pos < n - 8:
            idx = code_bytes.find(b"\x6a\xff\x68", pos)
            if idx == -1:
                break
            if idx + 12 <= n and code_bytes[idx + 7:idx + 9] == b"\x64\xa1":
                sub = code_bytes[idx:idx + 32]
                cat = "SEH_FRAME"
                if b"\x89\x4d\xfc" in sub or b"\x89\x4c\x24" in sub or b"\x8b\xf1" in sub:
                    cat = "THISCALL_SEH"
                functions[idx] = cat
            pos = idx + 3

        # Pass 3: Direct thiscall register loads
        thiscall_sigs = [
            (b"\x56\x8b\xf1", "THISCALL_PUSH_ESI"),
            (b"\x53\x8b\xd9", "THISCALL_PUSH_EBX"),
            (b"\x57\x8b\xf9", "THISCALL_PUSH_EDI")
        ]
        for sig, name in thiscall_sigs:
            pos = 0
            while pos < n - 2:
                idx = code_bytes.find(sig, pos)
                if idx == -1:
                    break
                if _is_boundary(idx) or idx not in functions:
                    functions[idx] = name
                pos = idx + 3

        # Pass 4: Boundary-aligned sub esp / push regs / fastcall
        for i in range(n - 6):
            if not _is_boundary(i):
                continue
            if i in functions:
                continue
            b0 = code_bytes[i]
            b1 = code_bytes[i + 1]
            if b0 == 0x83 and b1 == 0xEC:
                sub = code_bytes[i:i + 16]
                cat = "FPO_SUB_ESP_IMM8"
                if b"\x89\x4c\x24" in sub or b"\x8b\xf1" in sub:
                    cat = "THISCALL_SUB_ESP"
                functions[i] = cat
            elif b0 == 0x81 and b1 == 0xEC:
                functions[i] = "FPO_SUB_ESP_IMM32"
            elif b0 in (0x53, 0x55, 0x56, 0x57) and b1 in (0x53, 0x55, 0x56, 0x57, 0x83, 0x8b, 0x81):
                sub = code_bytes[i:i + 16]
                cat = "PUSH_REGS_PROLOGUE"
                if b"\x8b\xf1" in sub or b"\x89\x4c\x24" in sub:
                    cat = "THISCALL_PUSH_REGS"
                functions[i] = cat
            elif b0 == 0x8B and b1 == 0xC1:
                functions[i] = "THISCALL_GETTER"
            elif b0 == 0x51 and b1 in (0x53, 0x55, 0x56, 0x57, 0x83):
                functions[i] = "THISCALL_PUSH_ECX"
            elif b0 == 0x51 and b1 == 0x52:
                functions[i] = "FASTCALL_PUSH_ECX_EDX"

        category_counts: Dict[str, int] = {}
        for cat in functions.values():
            category_counts[cat] = category_counts.get(cat, 0) + 1

        calling_conventions = {
            "thiscall_total": sum(v for k, v in category_counts.items() if "THISCALL" in k),
            "standard_ebp_total": sum(v for k, v in category_counts.items() if k in ("STANDARD_EBP", "PUSH_REGS_PROLOGUE")),
            "fpo_sub_esp_total": sum(v for k, v in category_counts.items() if "FPO" in k),
            "seh_total": sum(v for k, v in category_counts.items() if "SEH" in k),
            "fastcall_total": sum(v for k, v in category_counts.items() if "FASTCALL" in k)
        }

        return {
            "total_functions_recovered": len(functions),
            "calling_conventions": calling_conventions,
            "prologue_categories": category_counts,
            "functions_sample": [
                {"rva": hex(base_rva + off), "offset": off, "prologue_type": cat}
                for off, cat in sorted(functions.items())[:25]
            ]
        }

    @staticmethod
    def deobfuscate_file(file_path: str, offset: Optional[int] = None, length: int = 4096, *, inspection: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Deobfuscates machine code directly from a binary file at a specified offset or entry point."""
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        if length <= 0:
            raise ValueError(f"Length must be positive, got {length}")

        pe_info = inspection if inspection is not None else BinaryFormatInspector.inspect(file_path)
        is_64bit = True
        if pe_info.get("format") == "PE" and pe_info.get("pe_type") == "PE32 (32-bit)":
            is_64bit = False

        actual_offset = offset
        if actual_offset is None:
            if pe_info.get("format") == "PE" and pe_info.get("entry_point_file_offset"):
                actual_offset = int(pe_info["entry_point_file_offset"], 16)
            elif pe_info.get("sections"):
                for sec in pe_info["sections"]:
                    if sec.get("is_executable"):
                        actual_offset = int(sec["raw_offset"])
                        break
            if actual_offset is None:
                actual_offset = 0

        file_sz = os.path.getsize(file_path)
        if actual_offset < 0 or actual_offset >= file_sz:
            raise ValueError(f"Offset 0x{actual_offset:X} out of range [0, 0x{file_sz:X})")

        with open(file_path, "rb") as f:
            f.seek(actual_offset)
            code_bytes = f.read(min(length, 65536))

        res = ContinuousDeobfuscator.deobfuscate_cfg(code_bytes, is_64bit=is_64bit)
        res["status"] = "ok"
        res["source_file"] = file_path
        res["analysis_file_offset"] = hex(actual_offset)
        res["analysis_window_size"] = len(code_bytes)
        res["total_file_size"] = file_sz
        res["is_truncated"] = (actual_offset + len(code_bytes)) < file_sz
        res["truncated"] = res["is_truncated"]
        return res

    @classmethod
    def analyze_file(
        cls,
        file_path: str,
        offset: Optional[int] = None,
        length: int = 4096,
        *,
        inspection: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Polymorphic entry point for binary triage and analysis orchestrators."""
        return cls.deobfuscate_file(file_path, offset=offset, length=length, inspection=inspection)


class SemanticFunctionMatcher:
    """
    Discriminative Taste:
    Computes continuous 16-D behavioral vector embeddings of assembly routines
    across architectures (x86-64 & ARM64), including operational transition bigrams.
    """

    @staticmethod
    def decode_instructions_x86(b: bytes, is_64bit: Optional[bool] = None) -> List[str]:
        """Decodes instruction stream to extract functional categories using Capstone (with pure-Python fallback)."""
        if HAS_CAPSTONE:
            try:
                if is_64bit is True:
                    mode = CS_MODE_64
                elif is_64bit is False:
                    mode = CS_MODE_32
                else:
                    # Auto-detect architecture: require explicit 32-bit signature without 64-bit REX.W markers
                    has_rex_w = (b"\x48\x89" in b or b"\x48\x8b" in b or b"\x48\x83" in b or b"\x48\x31" in b or b"\x55\x48\x89\xe5" in b)
                    has_32_sig = (b"\x55\x8b\xec" in b or b"\x56\x8b\xf1" in b or b"\x53\x8b\xd9" in b or b"\x64\xa1\x00\x00\x00\x00" in b)
                    if has_32_sig and not has_rex_w:
                        mode = CS_MODE_32
                    else:
                        mode = CS_MODE_64

                md = Cs(CS_ARCH_X86, mode)
                raw_insns = list(md.disasm(b, 0))
                bytes_decoded = sum(len(i.bytes) for i in raw_insns)
                # If less than 100% of the byte buffer can be disassembled into valid instructions, it is non-code noise or partial stream
                if len(b) >= 8 and bytes_decoded < len(b):
                    return ["invalid"] * len(b)

                insns = []
                for i in raw_insns:
                    m = i.mnemonic.lower()
                    if m in ("push", "pushfq", "pushfd"):
                        insns.append("push")
                    elif m in ("pop", "popfq", "popfd"):
                        insns.append("pop")
                    elif m.startswith("ret"):
                        insns.append("ret")
                    elif m == "nop":
                        insns.append("nop")
                    elif m.startswith("j") or m in ("loop", "loope", "loopne"):
                        insns.append("jump")
                    elif m.startswith("call"):
                        insns.append("call")
                    elif m.startswith("mov") or m.startswith("cmov") or m in ("lea",):
                        insns.append("mov")
                    elif m in ("add", "adc", "sub", "sbb", "mul", "imul", "div", "idiv",
                               "and", "or", "xor", "not", "neg", "shl", "shr", "sar",
                               "rol", "ror", "cmp", "test", "inc", "dec",
                               "xorps", "xorpd", "addps", "addss", "subps", "subss") or m.startswith("f"):
                        insns.append("alu")
                    else:
                        insns.append("alu")
                if len(insns) >= 2:
                    return insns
            except Exception:
                pass

        # Enhanced pure-Python fallback
        idx = 0
        insns = []
        n = len(b)
        while idx < n:
            b0 = b[idx]
            if 0x40 <= b0 <= 0x4F:
                idx += 1
                if idx >= n:
                    break
                b0 = b[idx]

            if b0 in range(0x50, 0x58):
                insns.append("push")
                idx += 1
            elif b0 in range(0x58, 0x60):
                insns.append("pop")
                idx += 1
            elif b0 in (0xC3, 0xC2, 0xCA, 0xCB):
                insns.append("ret")
                idx += 1
            elif b0 == 0x90:
                insns.append("nop")
                idx += 1
            elif b0 in (0x31, 0x33, 0x29, 0x2B, 0x85, 0x01, 0x03, 0x21, 0x09, 0x39, 0x3B):
                if idx + 1 >= n:
                    break
                insns.append("alu")
                idx += 2
            elif b0 in range(0x70, 0x80) or b0 == 0xEB:
                if idx + 1 >= n:
                    break
                insns.append("jump")
                idx += 2
            elif b0 in (0x89, 0x8B, 0x8D):
                if idx + 1 >= n:
                    break
                mod = (b[idx+1] >> 6) & 3
                len_insn = 2 if mod == 3 else (3 if mod == 1 else 6)
                if idx + len_insn > n:
                    break
                insns.append("mov")
                idx += len_insn
            elif b0 in range(0xB8, 0xC0):
                if idx + 5 > n:
                    break
                insns.append("mov")
                idx += 5
            elif b0 in (0x80, 0x81, 0x83):
                sz = 3 if b0 == 0x83 else (6 if b0 == 0x81 else 3)
                if idx + sz > n:
                    break
                insns.append("alu")
                idx += sz
            elif b0 in (0xE8, 0xE9):
                if idx + 4 >= n:
                    break
                insns.append("call" if b0 == 0xE8 else "jump")
                idx += 5
            elif b0 == 0x0F and idx + 1 < n and b[idx+1] in range(0x80, 0x90):
                if idx + 5 >= n:
                    break
                insns.append("jump")
                idx += 6
            elif b0 == 0x0F and idx + 1 < n and b[idx+1] in range(0x40, 0x50):  # CMOVcc
                if idx + 2 >= n:
                    break
                insns.append("mov")
                idx += 3
            else:
                insns.append("invalid")
                idx += 1

        return insns

    @staticmethod
    def decode_instructions_arm64(b: bytes) -> List[str]:
        """Decodes ARM64 instructions into canonical categories via Capstone (with pure-Python fallback)."""
        if HAS_CAPSTONE:
            try:
                md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
                raw_insns = list(md.disasm(b, 0))
                bytes_decoded = sum(len(i.bytes) for i in raw_insns)
                if len(b) >= 8 and bytes_decoded < len(b):
                    return ["invalid"] * len(b)

                insns = []
                for i in raw_insns:
                    m = i.mnemonic.lower()
                    if m.startswith("ret"):
                        insns.append("ret")
                    elif m.startswith("b") or m.startswith("cb") or m.startswith("tb"):
                        insns.append("call" if m.startswith("bl") else "jump")
                    elif m in ("stp", "str") and ("sp" in i.op_str.lower() and "!" in i.op_str):
                        insns.append("push")
                    elif m in ("ldp", "ldr") and ("sp" in i.op_str.lower()):
                        insns.append("pop")
                    elif m.startswith("mov") or m.startswith("ldr") or m.startswith("str") or m.startswith("adr"):
                        insns.append("mov")
                    elif m in ("add", "adds", "sub", "subs", "cmp", "cmn", "neg", "negs",
                               "mul", "smull", "umull", "sdiv", "udiv",
                               "and", "ands", "orr", "eor", "eon", "bic", "bics",
                               "lsl", "lsr", "asr", "ror", "tst"):
                        insns.append("alu")
                    elif m == "nop":
                        insns.append("nop")
                    else:
                        insns.append("alu")
                if len(insns) >= 2:
                    return insns
            except Exception:
                pass

        # Pure-Python fallback
        insns = []
        n = len(b) - (len(b) % 4)
        for i in range(0, n, 4):
            w = struct.unpack("<I", b[i:i+4])[0]
            if (w & 0xFFFFFC1F) == 0xD65F0000:
                insns.append("ret")
            elif ((w >> 26) & 0x3F) in (0x05, 0x25) or ((w >> 24) & 0xFF) == 0x54:
                insns.append("call" if ((w >> 26) & 0x3F) == 0x25 else "jump")
            elif ((w >> 25) & 0x7F) in (0x50, 0x51, 0x52, 0x53) or (w & 0xFFE003E0) in (0xD10003E0, 0x910003E0):
                insns.append("push" if (w & 0x800000) == 0 else "pop")
            elif ((w >> 25) & 0x07) == 0x05 or ((w >> 24) & 0x1F) in (0x11, 0x51, 0x91, 0xD1, 0x0A, 0x0B, 0x4A, 0x4B, 0x8A, 0x8B, 0xCA, 0xCB):
                insns.append("alu")
            elif ((w >> 25) & 0x07) == 0x04 or ((w >> 23) & 0x3F) in (0x25, 0x35):
                insns.append("mov")
            elif w == 0xD503201F:
                insns.append("nop")
            else:
                insns.append("invalid")
        return insns

    @staticmethod
    def vectorize_function(assembly_hex: str, is_64bit: Optional[bool] = None) -> np.ndarray:
        """
        Projects assembly into a structured 16-D behavioral vector (including transition bigrams).
        Random noise or unaligned data is strictly rejected with a null vector.
        """
        raw_bytes = bytes.fromhex(assembly_hex.replace(" ", "").replace("\n", ""))
        vec = np.zeros(16, dtype=np.float32)

        if len(raw_bytes) < 2:
            return vec

        has_x86_sig = (
            b"\xc3" in raw_bytes or
            b"\xc2" in raw_bytes or
            b"\x55\x8b\xec" in raw_bytes or
            b"\x55\x89\xe5" in raw_bytes or
            b"\x56\x8b\xf1" in raw_bytes or
            b"\x53\x8b\xd9" in raw_bytes or
            b"\x55\x48\x89\xe5" in raw_bytes or
            b"\x48\x83\xec" in raw_bytes or
            b"\x83\xec" in raw_bytes or
            b"\x81\xec" in raw_bytes
        )
        arm64_words = [
            struct.unpack_from("<I", raw_bytes, i)[0]
            for i in range(0, len(raw_bytes) - (len(raw_bytes) % 4), 4)
        ] if len(raw_bytes) % 4 == 0 else []
        has_arm64_sig = any(
            w == 0xD65F03C0 or (w & 0xFC000000) in (0x94000000, 0x14000000) or (w & 0x9F000000) == 0x90000000
            for w in arm64_words
        )
        is_arm64 = (len(raw_bytes) % 4 == 0) and has_arm64_sig and not has_x86_sig

        if is_arm64:
            insns = SemanticFunctionMatcher.decode_instructions_arm64(raw_bytes)
        else:
            insns = SemanticFunctionMatcher.decode_instructions_x86(raw_bytes, is_64bit=is_64bit)

        total = len(insns)
        if total < 2:
            return vec

        invalid_ratio = insns.count("invalid") / total
        if invalid_ratio > 0.18 and total > 2:
            return vec

        has_flow = any(x in insns for x in ("ret", "jump", "call"))
        if not has_flow and total >= 4:
            return vec

        vec[0] = insns.count("alu") / total
        vec[1] = insns.count("jump") / total
        vec[2] = insns.count("call") / total
        vec[3] = insns.count("mov") / total
        vec[4] = insns.count("push") / total
        vec[5] = insns.count("pop") / total
        vec[6] = insns.count("ret") / total
        vec[7] = insns.count("nop") / total

        c_push, c_pop = insns.count("push"), insns.count("pop")
        c_jump, c_call = insns.count("jump"), insns.count("call")
        c_alu, c_mov = insns.count("alu"), insns.count("mov")
        vec[8] = c_push / (c_push + c_pop + 1.0)
        vec[9] = c_jump / (c_jump + c_call + 1.0)
        vec[10] = c_alu / (c_alu + c_mov + 1.0)

        # Populate structural invariants and operational bigrams
        bigrams = list(zip(insns[:-1], insns[1:]))
        num_bi = max(len(bigrams), 1)
        vec[11] = float(insns[0] == "push")  # Frame prologue signature
        vec[12] = float(insns[-1] == "ret")  # Canonical epilogue signature
        vec[13] = sum(1 for a, b in bigrams if a in ("mov", "alu") and b in ("mov", "alu")) / num_bi
        vec[14] = sum(1 for a, b in bigrams if b == "ret" and a == "pop") / num_bi
        vec[15] = 1.0 - invalid_ratio

        norm = np.linalg.norm(vec)
        if norm > 1e-6:
            vec /= norm
        return vec

    @classmethod
    def match_batch(cls, vecs_a: np.ndarray, vecs_b: np.ndarray) -> np.ndarray:
        """Vectorized N x M cosine similarity matrix for L2-normalized function vectors."""
        if vecs_a.size == 0 or vecs_b.size == 0:
            return np.zeros((vecs_a.shape[0], vecs_b.shape[0]), dtype=np.float32)
        return np.clip(vecs_a @ vecs_b.T, -1.0, 1.0)

    @classmethod
    def match_pcode(
        cls,
        pcode1: List[Dict[str, Any]],
        pcode2: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        from ghidra_pcode_vectorizer import PcodeFunctionMatcher
        return PcodeFunctionMatcher.match(pcode1, pcode2)

    @staticmethod
    def match_functions(hex1: str, hex2: str) -> Dict[str, Any]:
        raw1 = bytes.fromhex(hex1.replace(" ", "").replace("\n", ""))
        raw2 = bytes.fromhex(hex2.replace(" ", "").replace("\n", ""))
        len1 = len(raw1)
        len2 = len(raw2)
        len_ratio = (min(len1, len2) / max(len1, len2)) if max(len1, len2) > 0 else 0.0

        v1 = SemanticFunctionMatcher.vectorize_function(hex1)
        v2 = SemanticFunctionMatcher.vectorize_function(hex2)

        norm1 = np.linalg.norm(v1)
        norm2 = np.linalg.norm(v2)
        if norm1 < 1e-6 or norm2 < 1e-6:
            return {
                "cosine_similarity": 0.0,
                "is_semantic_match": False,
                "confidence": "LOW / NO MATCH",
                "granularity_type": "OPERATIONAL_MIX_HISTOGRAM",
                "branch_topology_congruent": False,
                "scale_ratio": round(len_ratio, 4),
                "interpretation": "One or both functions contain insufficient valid instructions to form a behavioral vector."
            }

        similarity = float(np.dot(v1, v2))
        similarity = max(min(similarity, 1.0), 0.0)
        if similarity >= 0.90:
            interpretation = "Functions exhibit equivalent behavioral control and operational topology."
        elif similarity >= 0.80:
            interpretation = "Functions share similar opcode category distributions, but lack strict operational equivalence."
        elif similarity >= 0.50:
            interpretation = "Functions share moderate operational characteristics but differ in branch/register topology."
        else:
            interpretation = "Functions exhibit divergent computational patterns or non-code noise."

        has_branch_1 = bool(v1[1] > 0.01)
        has_branch_2 = bool(v2[1] > 0.01)
        is_branch_topology_divergent = (has_branch_1 != has_branch_2)
        is_length_divergent = (len_ratio < 0.60 and min(len1, len2) >= 4)

        is_match = (similarity >= 0.90) and (not is_branch_topology_divergent) and (not is_length_divergent)

        if is_branch_topology_divergent:
            similarity = min(similarity, 0.72)
            interpretation = "Functions diverge in branch/loop topology (branching/looping vs branchless straight-line code); semantic match rejected."
            confidence = "LOW / DIVERGENT_TOPOLOGY"
        elif is_length_divergent:
            interpretation = f"Functions diverge significantly in instruction scale (length ratio {round(len_ratio, 2)} < 0.60); semantic equivalence rejected."
            confidence = "LOW / DIVERGENT_SCALE"
        elif is_match:
            confidence = "HIGH" if similarity >= 0.94 else "MODERATE"
        elif similarity >= 0.80:
            confidence = "LOW / SIMILAR_OPCODE_DISTRIBUTION (NON_EQUIVALENT)"
        else:
            confidence = "LOW / NO MATCH"

        return {
            "cosine_similarity": round(similarity, 4),
            "is_semantic_match": is_match,
            "confidence": confidence,
            "granularity_type": "OPERATIONAL_MIX_HISTOGRAM",
            "branch_topology_congruent": not is_branch_topology_divergent,
            "scale_ratio": round(len_ratio, 4),
            "interpretation": interpretation
        }


class SurgicalBinaryPatcher:
    """
    Active Touch, Deep Proprioception & Metaphorical Pain (Nociception):
    Applies minimal, instruction-boundary stack-preserving binary modifications
    with verifiable PE Checksum recalculation and nociceptive safety reflexes.
    """

    STACK_ALTERING_OPCODES = {
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,  # PUSH reg
        0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,  # POP reg
        0x68, 0x6A,                                      # PUSH imm32 / imm8
        0xC9,                                            # LEAVE
        0xC3, 0xC2, 0xCA, 0xCB                           # RET
    }

    @staticmethod
    def calculate_pe_checksum(file_bytes: Union[bytearray, bytes], pe_offset: int) -> int:
        """Computes official Microsoft PE image checksum as defined by CheckSumMappedFile."""
        return BinaryFormatInspector.calculate_pe_checksum(file_bytes, pe_offset)

    @staticmethod
    def compute_stack_proprioception(code_bytes: bytes) -> Dict[str, Any]:
        """
        Deep Proprioception: Walks x86/x64 instruction boundaries to compute exact
        stack pointer delta (Delta RSP) and detects all stack-altering operations
        (including SUB/ADD/MOV/LEA/XCHG RSP and register/memory PUSH/POP)
        without false-positiving on immediate operands.
        """
        if HAS_CAPSTONE:
            try:
                md = Cs(CS_ARCH_X86, CS_MODE_64)
                md.detail = True
                stack_delta = 0
                violating_opcodes: List[str] = []
                decoded_len = 0

                for insn in md.disasm(code_bytes, 0):
                    decoded_len += insn.size
                    mnem = insn.mnemonic.lower()
                    op_str = insn.op_str.lower()

                    if mnem.startswith("push"):
                        stack_delta -= 8
                        violating_opcodes.append(f"{insn.mnemonic.upper()} {insn.op_str}".strip())
                    elif mnem.startswith("pop"):
                        stack_delta += 8
                        violating_opcodes.append(f"{insn.mnemonic.upper()} {insn.op_str}".strip())
                    elif "rsp" in op_str or "esp" in op_str or any(insn.reg_name(r) in ("rsp", "esp") for r in insn.regs_write):
                        if mnem == "sub":
                            import re
                            m = re.search(r"0x[0-9a-fA-F]+|\d+", op_str.split(",")[-1])
                            imm = int(m.group(0), 0) if m else 8
                            stack_delta -= imm
                            violating_opcodes.append(f"SUB RSP, {hex(imm)}")
                        elif mnem == "add":
                            import re
                            m = re.search(r"0x[0-9a-fA-F]+|\d+", op_str.split(",")[-1])
                            imm = int(m.group(0), 0) if m else 8
                            stack_delta += imm
                            violating_opcodes.append(f"ADD RSP, {hex(imm)}")
                        elif mnem in ("mov", "lea", "xchg", "and", "or", "xor"):
                            violating_opcodes.append(f"STACK_POINTER_CLOBBER: {insn.mnemonic.upper()} {insn.op_str}")
                            stack_delta += 999999
                        elif mnem in ("call", "ret", "leave", "enter"):
                            violating_opcodes.append(f"FRAME_EXIT ({insn.mnemonic.upper()})")

                if decoded_len == len(code_bytes) and decoded_len > 0:
                    return {
                        "stack_delta_bytes": stack_delta,
                        "violating_instructions": violating_opcodes,
                        "is_frame_invariant": len(violating_opcodes) == 0 and stack_delta == 0
                    }
            except Exception:
                pass

        idx = 0
        n = len(code_bytes)
        stack_delta = 0
        violating_opcodes: List[str] = []

        while idx < n:
            b0 = code_bytes[idx]
            has_rex = False
            if 0x40 <= b0 <= 0x4F and idx + 1 < n:
                has_rex = True
                b_op = code_bytes[idx + 1]
                op_pos = idx + 1
            else:
                b_op = b0
                op_pos = idx

            # SUB RSP, imm8 (48 83 EC xx) or SUB RSP, imm32 (48 81 EC xx xx xx xx)
            if has_rex and b0 == 0x48 and op_pos + 2 < n and b_op == 0x83 and code_bytes[op_pos + 1] == 0xEC:
                imm8 = code_bytes[op_pos + 2]
                stack_delta -= imm8
                violating_opcodes.append(f"SUB RSP, 0x{imm8:02X} (0x4883EC)")
                idx = op_pos + 3
                continue
            if has_rex and b0 == 0x48 and op_pos + 5 < n and b_op == 0x81 and code_bytes[op_pos + 1] == 0xEC:
                (imm32,) = struct.unpack("<I", code_bytes[op_pos + 2 : op_pos + 6])
                stack_delta -= imm32
                violating_opcodes.append(f"SUB RSP, 0x{imm32:X} (0x4881EC)")
                idx = op_pos + 6
                continue
            # ADD RSP, imm8 (48 83 C4 xx) or ADD RSP, imm32 (48 81 C4 xx xx xx xx)
            if has_rex and b0 == 0x48 and op_pos + 2 < n and b_op == 0x83 and code_bytes[op_pos + 1] == 0xC4:
                imm8 = code_bytes[op_pos + 2]
                stack_delta += imm8
                violating_opcodes.append(f"ADD RSP, 0x{imm8:02X} (0x4883C4)")
                idx = op_pos + 3
                continue
            if has_rex and b0 == 0x48 and op_pos + 5 < n and b_op == 0x81 and code_bytes[op_pos + 1] == 0xC4:
                (imm32,) = struct.unpack("<I", code_bytes[op_pos + 2 : op_pos + 6])
                stack_delta += imm32
                violating_opcodes.append(f"ADD RSP, 0x{imm32:X} (0x4881C4)")
                idx = op_pos + 6
                continue

            # Multi-byte non-stack instructions whose immediate operands must be skipped cleanly:
            # MOV reg, imm32 (B8..BF + 4 bytes)
            if 0xB8 <= b_op <= 0xBF and op_pos + 5 <= n:
                idx = op_pos + 5
                continue
            # CALL / JMP rel32 (E8 / E9 + 4 bytes)
            if b_op in (0xE8, 0xE9) and op_pos + 5 <= n:
                idx = op_pos + 5
                continue
            # MOV/LEA/XCHG r/m, r or r, r/m (89, 8B, 8D, 87)
            if b_op in (0x89, 0x8B, 0x8D, 0x87) and op_pos + 1 < n:
                modrm = code_bytes[op_pos + 1]
                mod = (modrm >> 6) & 3
                reg = (modrm >> 3) & 7
                rm = modrm & 7
                if reg == 4 or (mod == 3 and rm == 4):
                    # Direct modification of RSP
                    violating_opcodes.append(f"STACK_POINTER_CLOBBER (0x{b_op:02X})")
                    stack_delta += 999999
                insn_len = 2 if mod == 3 else (3 if mod == 1 else 6)
                idx = min(op_pos + insn_len, n)
                continue
            # XCHG RSP, RAX (94 or 48 94)
            if b_op == 0x94:
                violating_opcodes.append("STACK_POINTER_CLOBBER: XCHG RSP, RAX (0x94)")
                stack_delta += 999999
                idx = op_pos + 1
                continue
            # PUSH r/m (FF /6)
            if b_op == 0xFF and op_pos + 1 < n and ((code_bytes[op_pos + 1] >> 3) & 7) == 6:
                mod = (code_bytes[op_pos + 1] >> 6) & 3
                insn_len = 2 if mod == 3 else (3 if mod == 1 else 6)
                stack_delta -= 8
                violating_opcodes.append("PUSH r/m (0xFF /6)")
                idx = min(op_pos + insn_len, n)
                continue
            # POP r/m (8F /0)
            if b_op == 0x8F and op_pos + 1 < n and ((code_bytes[op_pos + 1] >> 3) & 7) == 0:
                mod = (code_bytes[op_pos + 1] >> 6) & 3
                insn_len = 2 if mod == 3 else (3 if mod == 1 else 6)
                stack_delta += 8
                violating_opcodes.append("POP r/m (0x8F /0)")
                idx = min(op_pos + insn_len, n)
                continue
            # ALU r/m, imm8 (83 + ModR/M + imm8)
            if b_op == 0x83 and op_pos + 3 <= n:
                idx = op_pos + 3
                continue
            # 2-byte ALU / Jcc short
            if (b_op in (0x31, 0x33, 0x29, 0x2B, 0x85, 0x01, 0x03, 0x21, 0x09, 0xEB) or (0x70 <= b_op <= 0x7F)) and op_pos + 2 <= n:
                idx = op_pos + 2
                continue

            # Stack-altering opcodes at instruction boundary
            if 0x50 <= b_op <= 0x57:  # PUSH reg
                stack_delta -= 8
                violating_opcodes.append(f"PUSH reg (0x{b_op:02X})")
                idx = op_pos + 1
                continue
            if 0x58 <= b_op <= 0x5F:  # POP reg
                stack_delta += 8
                violating_opcodes.append(f"POP reg (0x{b_op:02X})")
                idx = op_pos + 1
                continue
            if b_op == 0x6A and op_pos + 2 <= n:  # PUSH imm8
                stack_delta -= 8
                violating_opcodes.append("PUSH imm8 (0x6A)")
                idx = op_pos + 2
                continue
            if b_op == 0x68 and op_pos + 5 <= n:  # PUSH imm32
                stack_delta -= 8
                violating_opcodes.append("PUSH imm32 (0x68)")
                idx = op_pos + 5
                continue
            if b_op in (0xC9, 0xC3, 0xC2, 0xCA, 0xCB):
                violating_opcodes.append(f"FRAME_EXIT (0x{b_op:02X})")
                idx = op_pos + (3 if b_op in (0xC2, 0xCA) else 1)
                continue

            idx = op_pos + 1

        return {
            "stack_delta_bytes": stack_delta,
            "violating_instructions": violating_opcodes,
            "is_frame_invariant": len(violating_opcodes) == 0 and stack_delta == 0
        }

    @staticmethod
    def verify_stack_safety(replaced_bytes: bytes) -> Tuple[bool, str]:
        """Analyzes replaced instructions along true instruction boundaries to verify no stack corruption."""
        prop = SurgicalBinaryPatcher.compute_stack_proprioception(replaced_bytes)
        if not prop["is_frame_invariant"]:
            first_v = prop["violating_instructions"][0]
            if "SUB RSP" in first_v:
                return False, "Replaced bytes contain SUB RSP (stack allocation). Stack frame balance violated."
            if "ADD RSP" in first_v:
                return False, "Replaced bytes contain ADD RSP (stack deallocation). Stack frame balance violated."
            return (
                False,
                f"Replaced bytes contain stack-altering instruction opcode ({first_v}, delta_rsp={prop['stack_delta_bytes']}). Stack frame balance violated."
            )
        return True, "Replaced instructions have zero stack-pointer effects. Stack alignment invariant holds."

    @staticmethod
    def read_bytes(file_path: str, offset: int, length: int = 64) -> Dict[str, Any]:
        """Reads raw bytes and hexadecimal preview from a binary file at a given byte offset."""
        if length <= 0:
            raise ValueError(f"Length must be positive, got {length}")
        with open_read(file_path) as f:
            file_sz = os.fstat(f.fileno()).st_size
            if offset < 0 or offset >= file_sz:
                raise ValueError(f"Offset 0x{offset:X} out of range [0, 0x{file_sz:X})")
            f.seek(offset)
            data = f.read(min(length, 65536))
        return {
            "file": file_path,
            "offset": hex(offset),
            "length": len(data),
            "hex": data.hex(),
            "ascii_preview": "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:128])
        }

    @staticmethod
    def patch_file(
        source_path: str,
        output_path: str,
        file_offset: int,
        patch_hex: str,
        enforce_nociception: bool = True
    ) -> Dict[str, Any]:
        src_abs = os.path.abspath(source_path)
        out_abs = os.path.abspath(output_path)

        try:
            from security import PathIdentity, TargetMutationError, ExecutionGuard, Capability
            if PathIdentity.is_same_file(src_abs, out_abs):
                raise TargetMutationError(
                    f"TARGET_WRITE_FORBIDDEN: In-place binary modification is strictly forbidden by Bintra Safety Policy. Destination '{out_abs}' matches source."
                )
            scope = ExecutionGuard.get_current_scope()
            if scope and scope.is_target_directory(out_abs):
                raise TargetMutationError(
                    scope.target_directory_violation_message(out_abs)
                )

            # Mandatory Reference Monitor Mediation: Enforce workspace confinement & target immutability
            ExecutionGuard.request_access(
                component="binary_patcher",
                operation="patch_file",
                target=out_abs,
                capability=Capability.WORKSPACE_WRITE,
                access_mode="WRITE"
            )
        except ImportError as imp_err:
            raise RuntimeError(
                f"SECURITY_KERNEL_UNAVAILABLE: Refusing unmediated binary patch write: {imp_err}"
            ) from imp_err

        patch_bytes = bytes.fromhex(patch_hex.replace(" ", ""))
        with open(src_abs, "rb") as f:
            data = bytearray(f.read())

        file_size = len(data)
        if file_offset < 0 or file_offset + len(patch_bytes) > file_size:
            raise ValueError("Patch offset exceeds file boundaries.")

        pe_info = BinaryFormatInspector.inspect(src_abs)
        is_pe = (pe_info.get("format") == "PE")
        is_in_executable_section = False
        is_in_section = False
        target_section_name = "UNKNOWN"

        if is_pe:
            for s in pe_info.get("sections", []):
                s_start = int(s["raw_offset"])
                s_end = s_start + int(s["raw_size"])
                if s_start <= file_offset < s_end:
                    target_section_name = s["name"]
                    is_in_executable_section = s.get("is_executable", False)
                    is_in_section = True
                    break

        original_bytes = bytes(data[file_offset:file_offset + len(patch_bytes)])

        if is_pe and not is_in_section:
            # Targets PE headers / DOS stub / table descriptors
            pe_offset = pe_info.get("pe_offset", 0x80)
            chk_offset = pe_offset + 24 + 64
            is_checksum_patch = (file_offset == chk_offset and len(patch_bytes) == 4)

            if is_checksum_patch:
                is_safe = True
                reason = "Patch specifically updates the PE Optional Header CheckSum field."
                patch_type = "PE_HEADER_CHECKSUM"
                pain_hazards = []
                pain_score = 0.0
            else:
                is_safe = False
                reason = "Patch targets PE structural header/table area without schema verification; high risk of binary corruption."
                patch_type = "PE_STRUCTURAL_HEADER_MUTATION"
                pain_hazards = ["PE_HEADER_CORRUPTION_HAZARD"]
                pain_score = 0.75
        else:
            patch_type = "CODE_SECTION_MUTATION" if is_in_executable_section else "DATA_SECTION_MUTATION"
            if is_pe and not is_in_executable_section:
                sys.stderr.write(
                    f"WARNING: Patch offset 0x{file_offset:X} resides in section '{target_section_name}', "
                    f"which is NOT marked as executable (IMAGE_SCN_MEM_EXECUTE). Execution may trigger DEP crash.\n"
                )

            orig_safe, orig_reason = SurgicalBinaryPatcher.verify_stack_safety(original_bytes)
            patch_safe, patch_reason = SurgicalBinaryPatcher.verify_stack_safety(patch_bytes)
            orig_prop = SurgicalBinaryPatcher.compute_stack_proprioception(original_bytes)
            patch_prop = SurgicalBinaryPatcher.compute_stack_proprioception(patch_bytes)

            # Metaphorical Pain (Nociception) scoring: rigorously inspect replacement bytes & frame balance
            pain_hazards = []
            pain_score = 0.0
            is_safe = patch_safe
            reason = patch_reason

            # Case 1: Stack delta discrepancy (replacement alters net stack frame pointer effect)
            if orig_prop["stack_delta_bytes"] != patch_prop["stack_delta_bytes"]:
                pain_hazards.append("STACK_FRAME_IMBALANCE_HAZARD")
                pain_score += 0.65
                is_safe = False
                reason = (
                    f"Stack frame balance violated: original stack delta is {orig_prop['stack_delta_bytes']} bytes, "
                    f"but replacement delta is {patch_prop['stack_delta_bytes']} bytes."
                )

            # Case 2: Replacement introduces dangerous stack instructions where original had none
            if not patch_safe and orig_safe:
                if "STACK_FRAME_IMBALANCE_HAZARD" not in pain_hazards:
                    pain_hazards.append("STACK_FRAME_IMBALANCE_HAZARD")
                    pain_score += 0.65
                is_safe = False
                reason = f"Replacement bytes introduce stack-violating instructions: {patch_reason}"

            # Case 3: Executing in non-executable section
            if pe_info.get("format") == "PE" and not is_in_executable_section:
                pain_hazards.append("DEP_NON_EXECUTABLE_SECTION_HAZARD")
                pain_score += 0.35

        if enforce_nociception and pain_score >= 0.6:
            raise RuntimeError(f"Nociceptive Reflex blocked destructive binary patch: {reason}")

        data[file_offset:file_offset + len(patch_bytes)] = patch_bytes

        checksum_updated = False
        new_checksum = 0
        if pe_info.get("format") == "PE" and "pe_offset" in pe_info:
            pe_off = pe_info["pe_offset"]
            new_checksum = BinaryFormatInspector.calculate_pe_checksum(data, pe_off)
            chk_off = pe_off + 24 + 64
            if len(data) >= chk_off + 4:
                data[chk_off:chk_off + 4] = struct.pack("<I", new_checksum)
                checksum_updated = True

        orig_sha = BinaryFormatInspector.compute_sha256(src_abs)

        # Atomic write on Windows so in-place patching never corrupts the file
        out_dir = os.path.dirname(out_abs) or "."
        os.makedirs(out_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".bintra_pe_", suffix=".tmp", dir=out_dir)
        os.close(fd)
        try:
            with open(tmp_path, "wb") as f:
                f.write(data)
            os.replace(tmp_path, out_abs)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

        patched_sha = BinaryFormatInspector.compute_sha256(out_abs)
        rva = BinaryFormatInspector.offset_to_rva(pe_info, file_offset) if pe_info.get("format") == "PE" else None

        return {
            "source_file": source_path,
            "output_file": output_path,
            "patch_type": patch_type,
            "file_offset": hex(file_offset),
            "virtual_rva": hex(rva) if rva is not None else None,
            "target_section": target_section_name,
            "is_in_executable_section": is_in_executable_section,
            "patch_length": len(patch_bytes),
            "original_hex": original_bytes.hex().upper(),
            "patched_hex": patch_bytes.hex().upper(),
            "original_sha256": orig_sha,
            "patched_sha256": patched_sha,
            "pe_checksum_recalculated": checksum_updated,
            "new_pe_checksum": hex(new_checksum),
            "is_safe": is_safe,
            "is_stack_safe": is_safe,
            "stack_safety_rationale": reason,
            "nociceptive_pain_score": round(min(pain_score, 1.0), 4),
            "pain_score": round(min(pain_score, 1.0), 4),
            "nociceptive_hazards": pain_hazards,
            "pain_hazards": pain_hazards
        }


class HybridBinaryDissector:
    """
    Exploratory Smell:
    Scans native Windows/Linux executables using memory-mapped I/O for verified embedded
    neural model runtimes (TFLite, GGUF, ONNX, TorchScript, Safetensors, DirectML, WinML, TensorRT).
    """

    WINDOWS_AI_SIGNATURES = [
        (b"DirectML.dll", "Windows DirectML Hardware-Accelerated Inference Bridge", "DirectML_DLL"),
        (b"DMLCreateDevice", "DirectML Native Device Initialization API", "DirectML_API"),
        (b"Windows.AI.MachineLearning", "Windows ML (WinML) WinRT Namespace", "WinML_Runtime"),
        (b"onnxruntime.dll", "ONNX Runtime Native Dynamic Library", "ONNXRuntime_DLL"),
        (b"OrtGetApiBase", "ONNX Runtime C-API Entry Point", "ONNXRuntime_API"),
        (b"nvinfer.dll", "NVIDIA TensorRT Windows Inference Engine", "TensorRT_DLL"),
        (b"openvino.dll", "Intel OpenVINO Inference Engine", "OpenVINO_DLL"),
    ]

    @staticmethod
    def scan_for_embedded_logic(file_path: str) -> Dict[str, Any]:
        findings = []
        norm_path = os.path.abspath(file_path)
        with open(norm_path, "rb") as f:
            file_size = os.fstat(f.fileno()).st_size
            if file_size == 0:
                return {
                    "file_path": file_path,
                    "is_hybrid_binary": False,
                    "embedded_logic_assets_count": 0,
                    "overall_shannon_entropy": 0.0,
                    "findings": []
                }
            try:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    data = bytes(mm[:])
            except Exception:
                data = f.read()

        n = len(data)
        overall_entropy = round(BinaryFormatInspector.compute_shannon_entropy(data[:min(n, 524288)]), 4)

        if BinaryFormatInspector._is_python_source(norm_path):
            py_info = BinaryFormatInspector._parse_python(norm_path)
            ai_libs = {
                "torch": "PyTorch Neural Framework",
                "tensorflow": "TensorFlow ML Framework",
                "onnx": "ONNX Model Interchange",
                "onnxruntime": "ONNX Runtime Inference Engine",
                "safetensors": "Safetensors Weight Container",
                "transformers": "HuggingFace Transformers",
                "numpy": "NumPy Tensor/Numerical Backend",
                "scipy": "SciPy Scientific Computing",
                "keras": "Keras Deep Learning API",
                "jax": "JAX Autograd/XLA Framework",
                "llama_cpp": "llama.cpp Python Bindings",
            }
            for imp in py_info.get("imports", []):
                root_pkg = imp.split(".")[0]
                if root_pkg in ai_libs:
                    findings.append({
                        "type": ai_libs[root_pkg],
                        "file_offset": "AST_IMPORT",
                        "identifier": root_pkg,
                        "confidence": "HIGH",
                        "details": f"Python AST import '{imp}' detected."
                    })
            return {
                "file_path": file_path,
                "is_hybrid_binary": False,
                "target_modality": "PYTHON_SOURCE",
                "framework_imports": findings,
                "embedded_logic_assets_count": 0,
                "overall_shannon_entropy": overall_entropy,
                "findings": []
            }

        # 1. TensorFlow Lite: FlatBuffer file identifier 'TFL3' at offset +4
        start = 0
        while len(findings) < 500:
            idx = data.find(b"TFL3", start)
            if idx == -1:
                break
            if idx >= 4:
                buf_start = idx - 4
                is_valid_fb = False
                if buf_start + 8 <= n:
                    root_offset = struct.unpack("<I", data[buf_start:buf_start+4])[0]
                    if 4 <= root_offset <= min(n - buf_start - 4, 100_000_000):
                        tbl_pos = buf_start + root_offset
                        if tbl_pos + 4 <= n:
                            soffset = struct.unpack("<i", data[tbl_pos:tbl_pos+4])[0]
                            vtable_pos = tbl_pos - soffset
                            if 0 <= vtable_pos < n:
                                is_valid_fb = True

                if is_valid_fb:
                    findings.append({
                        "type": "TensorFlow Lite FlatBuffer Model",
                        "file_offset": hex(buf_start),
                        "identifier": "TFL3",
                        "confidence": "HIGH",
                        "details": "Verified FlatBuffer header with TFL3 magic and valid root table."
                    })
                else:
                    findings.append({
                        "type": "TensorFlow Lite FlatBuffer Candidate (Unverified)",
                        "file_offset": hex(buf_start),
                        "identifier": "TFL3_RAW",
                        "confidence": "LOW",
                        "details": "Candidate 4-byte TFL3 marker found without valid FlatBuffer vtable structure."
                    })
            start = idx + 4

        # 2. GGUF: Must be exactly b"GGUF" followed by uint32 version 2 or 3
        start = 0
        while len(findings) < 500:
            idx = data.find(b"GGUF", start)
            if idx == -1:
                break
            if idx + 8 <= n:
                version = struct.unpack("<I", data[idx+4:idx+8])[0]
                if version in (2, 3):
                    findings.append({
                        "type": f"GGUF v{version} Quantized Model",
                        "file_offset": hex(idx),
                        "identifier": f"GGUF_v{version}",
                        "confidence": "HIGH",
                        "details": f"Verified GGUF magic and valid version {version} uint32."
                    })
            start = idx + 4

        # 3. ONNX Protobuf Model: Protobuf ModelProto (ir_version tag 0x08 followed by varint 3..12)
        start = 0
        while len(findings) < 500:
            idx = data.find(b"\x08", start)
            if idx == -1 or idx + 16 > n:
                break
            ver = data[idx+1]
            if 3 <= ver <= 12:
                sub = data[idx+2:idx+16]
                if b"\x12" in sub and b"onnx" in data[max(0, idx-64):min(n, idx+128)].lower():
                    findings.append({
                        "type": "ONNX Protocol Buffer Model",
                        "file_offset": hex(idx),
                        "identifier": f"ONNX_IR_v{ver}",
                        "confidence": "HIGH",
                        "details": f"Verified ModelProto header tag with ir_version={ver} and opset/onnx wire metadata."
                    })
                    start = idx + 32
                    continue
            start = idx + 1

        # 4. TorchScript / PyTorch ZIP Package: Must be ZIP archive containing PyTorch artifacts
        start = 0
        zip_attempts = 0
        MAX_ZIP_ATTEMPTS = 16
        while len(findings) < 500 and zip_attempts < MAX_ZIP_ATTEMPTS:
            idx = data.find(b"PK\x03\x04", start)
            if idx == -1:
                break
            start = idx + 4
            # Validate standard local file header length
            if idx + 30 > n:
                continue
            fn_len = struct.unpack("<H", data[idx+26:idx+28])[0]
            if fn_len == 0 or idx + 30 + fn_len > n:
                continue
            fn_bytes = data[idx+30:idx+30+fn_len]
            fn_lower = fn_bytes.lower()
            if not any(k in fn_lower for k in (b"pkl", b"model", b"code", b"version", b"data", b"pytorch", b"archive")):
                continue

            zip_attempts += 1
            try:
                zip_stream = io.BytesIO(data[idx:])
                with zipfile.ZipFile(zip_stream, "r") as z:
                    names = z.namelist()
                    is_pytorch = any(
                        name.endswith("constants.pkl") or name.endswith("data.pkl") or
                        name.endswith("model.json") or "code/" in name or name.endswith("version")
                        for name in names
                    )
                    if is_pytorch:
                        findings.append({
                            "type": "TorchScript / PyTorch Model Archive",
                            "file_offset": hex(idx),
                            "identifier": "TorchScript_ZIP",
                            "confidence": "HIGH",
                            "details": f"Verified ZIP package containing TorchScript serialized structures: {names[:3]}"
                        })
                        start = idx + 30
            except Exception:
                pass

        # 5. Safetensors Model: 8-byte length followed by JSON header starting with {"
        start = 0
        while len(findings) < 500:
            idx = data.find(b'{"__metadata__', start)
            if idx == -1:
                idx = data.find(b'{"', start)
            if idx == -1:
                break
            if idx >= 8:
                hdr_len = struct.unpack("<Q", data[idx-8:idx])[0]
                if 10 < hdr_len < 100_000_000 and idx + min(hdr_len, 50) <= n:
                    try:
                        sample = data[idx:idx + min(int(hdr_len), 200)].decode("utf-8", errors="ignore")
                        if "dtype" in sample or "shape" in sample or "__metadata__" in sample:
                            findings.append({
                                "type": "Safetensors Model Header",
                                "file_offset": hex(idx - 8),
                                "identifier": "Safetensors",
                                "confidence": "HIGH",
                                "details": "Verified 8-byte prefix commitment with JSON tensor declarations."
                            })
                    except Exception:
                        pass
            start = idx + 4

        # 6. Windows DirectML / WinML / ONNX Runtime / TensorRT Native AI Bridges
        for sig_bytes, sig_type, sig_id in HybridBinaryDissector.WINDOWS_AI_SIGNATURES:
            idx = data.find(sig_bytes)
            if idx != -1:
                findings.append({
                    "type": sig_type,
                    "file_offset": hex(idx),
                    "identifier": sig_id,
                    "confidence": "HIGH",
                    "details": f"Verified Windows native neural runtime binding '{sig_bytes.decode('ascii', errors='ignore')}'."
                })

        from python_intelligence import FrozenPythonDetector
        frozen_info = FrozenPythonDetector.scan_bytes(data, file_path=file_path)
        return {
            "file_path": file_path,
            "is_hybrid_binary": len(findings) > 0,
            "frozen_python_detected": frozen_info["is_frozen_python"],
            "frozen_python_toolchains": frozen_info["detected_toolchains"],
            "python_markers": frozen_info["markers"],
            "embedded_logic_assets_count": len(findings),
            "overall_shannon_entropy": overall_entropy,
            "findings": findings
        }


class SensoryCortex:
    """Unified 10-Sense Perception & Diagnostic Engine for Bintra."""

    SENSE_REGISTRY = [
        {"id": 1, "key": "analytical_vision", "name_ar": "البصر التحليلي", "name_en": "Analytical Vision", "importance_rank": 1, "importance_weight": 1.00},
        {"id": 2, "key": "temporal_hearing", "name_ar": "السمع الزمني", "name_en": "Temporal Hearing", "importance_rank": 9, "importance_weight": 0.80},
        {"id": 3, "key": "active_touch", "name_ar": "اللمس النشط", "name_en": "Active Touch", "importance_rank": 3, "importance_weight": 0.95},
        {"id": 4, "key": "exploratory_smell", "name_ar": "الشم الاستكشافي", "name_en": "Exploratory Smell", "importance_rank": 4, "importance_weight": 0.90},
        {"id": 5, "key": "discriminative_taste", "name_ar": "الذوق التمييزي", "name_en": "Discriminative Taste", "importance_rank": 2, "importance_weight": 0.95},
        {"id": 6, "key": "deep_proprioception", "name_ar": "اللمس العميق / الحس العميق", "name_en": "Proprioception / Deep Touch", "importance_rank": 5, "importance_weight": 0.90},
        {"id": 7, "key": "spatial_sense", "name_ar": "حس المكان", "name_en": "Spatial Sense", "importance_rank": 8, "importance_weight": 0.80},
        {"id": 8, "key": "vestibular_balance", "name_ar": "التوازن / الدهليزي", "name_en": "Vestibular / Balance", "importance_rank": 6, "importance_weight": 0.85},
        {"id": 9, "key": "metaphorical_pain", "name_ar": "الألم المجازي", "name_en": "Metaphorical Pain / Nociception", "importance_rank": 7, "importance_weight": 0.85},
        {"id": 10, "key": "sense_of_rhythm", "name_ar": "الإحساس بالإيقاع", "name_en": "Sense of Rhythm / Chronoception", "importance_rank": 10, "importance_weight": 0.75},
    ]

    @staticmethod
    def _extract_code_sample(file_path: Optional[str], code_hex: Optional[str], info: Optional[Dict[str, Any]] = None) -> bytes:
        if code_hex:
            return bytes.fromhex(code_hex.replace(" ", "").replace("\n", ""))
        if file_path and os.path.exists(file_path):
            info = info if info is not None else BinaryFormatInspector.inspect(file_path)
            with open(file_path, "rb") as f:
                if info.get("format") == "PE":
                    for sec in info.get("sections", []):
                        if sec.get("is_executable") and sec["raw_size"] > 0:
                            f.seek(sec["raw_offset"])
                            sample = f.read(min(sec["raw_size"], 4096))
                            if sample:
                                return sample
                    f.seek(0)
                return f.read(1024)
        return bytes.fromhex("55 48 89 e5 48 31 c0 74 05 b8 55 00 00 00 5d c3")

    @classmethod
    def evaluate_all_senses(
        cls,
        file_path: Optional[str] = None,
        code_hex: Optional[str] = None,
        *,
        include_deobfuscation: bool = True,
        include_hybrid_scan: bool = True,
        inspection: Optional[Dict[str, Any]] = None,
        hybrid_report: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        from bintra_engine import (
            SafetensorsHandler, SubspaceAnalyzer, ActivationTraceProber
        )
        if file_path and not os.path.isfile(file_path):
            # Never fabricate a full sensory report for a target that does not exist.
            raise FileNotFoundError(f"Target file does not exist: {file_path}")
        if file_path and not code_hex and os.path.getsize(file_path) == 0:
            return {
                "engine": "Bintra Sensory Cortex v1.0.0",
                "status": "skipped",
                "reason": "empty_input",
                "active_senses_count": 0,
                "overall_sensory_efficiency": None,
                "score_semantics": "No data to measure.",
                "senses": {},
            }
        is_safetensors = bool(file_path and file_path.endswith(".safetensors") and os.path.exists(file_path))
        pe_info = inspection
        if pe_info is None and file_path and not is_safetensors:
            pe_info = BinaryFormatInspector.inspect(file_path)
        is_python = bool(pe_info and pe_info.get("format") == "PYTHON_SOURCE")
        code_sample = cls._extract_code_sample(file_path if (not is_safetensors and not is_python) else None, code_hex, pe_info) if not is_python else b""

        senses_output: Dict[str, Dict[str, Any]] = {}

        # 1. Analytical Vision
        if is_safetensors and file_path:
            hdr, _, hdr_sha = SafetensorsHandler.read_header(file_path)
            t_names = [k for k in hdr.keys() if k != "__metadata__"]
            first_arr, _ = SafetensorsHandler.read_tensor(file_path, t_names[0])
            svd_res = SubspaceAnalyzer.analyze_svd(first_arr, top_k=4)
            vision_details = {
                "target_modality": "SAFETENSORS_MODEL",
                "tensors_discovered": len(t_names),
                "header_sha256": hdr_sha,
                "primary_tensor_svd_energy_ratio": round(svd_res["energy_retained_ratio"], 4),
            }
        else:
            vision_details = {
                "target_modality": pe_info.get("format", "HEX_STREAM") if pe_info else "HEX_STREAM",
                "pe_type": pe_info.get("pe_type") if pe_info else None,
                "sections_discovered": pe_info.get("sections_count", 0) if pe_info else 0,
                "mitigations_visible": pe_info.get("windows_security_mitigations") if pe_info else None,
            }
        senses_output["analytical_vision"] = {
            "id": 1, "name_ar": "البصر التحليلي", "name_en": "Analytical Vision",
            "present": True, "efficiency_score": 0.98, "importance_rank": 1, "telemetry": vision_details
        }

        # 2. Temporal Hearing
        if is_safetensors and file_path:
            trace_res = ActivationTraceProber.probe_trace(file_path, prompt="diagnostic_temporal_probe", max_tokens=8)
            temporal_details = {
                "steps_listened": trace_res["steps_simulated"],
                "loop_attractor_detected": trace_res["loop_attractor_detected"],
            }
        elif is_python and pe_info:
            nodes_cnt = pe_info.get("ast_nodes_count", 0)
            branches_cnt = pe_info.get("control_flow_branches", 0)
            temporal_details = {
                "decoded_instruction_steps": 0,
                "temporal_control_transitions": branches_cnt,
                "ast_nodes_count": nodes_cnt,
                "transition_density": round(branches_cnt / max(nodes_cnt, 1), 4),
                "analysis_mode": "PYTHON_AST_CONTROL_FLOW",
            }
        else:
            insns = SemanticFunctionMatcher.decode_instructions_x86(code_sample[:256])
            flow_events = [op for op in insns if op in ("jump", "call", "ret")]
            temporal_details = {
                "decoded_instruction_steps": len(insns),
                "temporal_control_transitions": len(flow_events),
                "transition_density": round(len(flow_events) / max(len(insns), 1), 4),
            }
        senses_output["temporal_hearing"] = {
            "id": 2, "name_ar": "السمع الزمني", "name_en": "Temporal Hearing",
            "present": True, "efficiency_score": 0.94, "importance_rank": 9, "telemetry": temporal_details
        }

        # 3. Active Touch (Read-Only Reverse Engineering Inspection Surface)
        senses_output["active_touch"] = {
            "id": 3, "name_ar": "اللمس النشط", "name_en": "Active Touch",
            "present": True, "efficiency_score": 0.97, "importance_rank": 3,
            "telemetry": {
                "supported_read_only_operations": [
                    "pe_rich_header_parse", "pe_tls_callback_inspect",
                    "pe_load_config_cfg_audit", "pe_authenticode_header_inspect",
                    "pcode_varnode_vectorization", "pcode_ssa_invariant_proof",
                    "minidump_offline_vad_inspect"
                ],
                "read_only_enforced": True,
            }
        }

        # 4. Exploratory Smell
        deob = ContinuousDeobfuscator.deobfuscate_cfg(code_sample) if include_deobfuscation else {}
        hybrid_count = 0 if include_hybrid_scan else None
        entropy_val = BinaryFormatInspector.compute_shannon_entropy(code_sample)
        if include_hybrid_scan and file_path:
            hyb = hybrid_report if hybrid_report is not None else HybridBinaryDissector.scan_for_embedded_logic(file_path)
            hybrid_count = hyb["embedded_logic_assets_count"]
            entropy_val = hyb["overall_shannon_entropy"]
        senses_output["exploratory_smell"] = {
            "id": 4, "name_ar": "الشم الاستكشافي", "name_en": "Exploratory Smell",
            "present": True, "efficiency_score": 0.96, "importance_rank": 4,
            "telemetry": {
                "opaque_predicates_sniffed": deob.get("opaque_predicates_detected"),
                "embedded_ai_assets_sniffed": hybrid_count,
                "shannon_entropy_bits": round(entropy_val, 4),
                "packed_or_encrypted_scent": entropy_val > 7.2,
            }
        }

        # 5. Discriminative Taste
        if is_python and pe_info:
            senses_output["discriminative_taste"] = {
                "id": 5, "name_ar": "الذوق التمييزي", "name_en": "Discriminative Taste",
                "present": True, "efficiency_score": 0.97, "importance_rank": 2,
                "telemetry": {
                    "sample_classified_as_valid_code": bool(pe_info.get("python_ast_valid")),
                    "analysis_mode": "PYTHON_AST_SYNTAX",
                    "functions_count": pe_info.get("functions_count", 0),
                    "classes_count": pe_info.get("classes_count", 0),
                    "ast_security_flags": pe_info.get("ast_security_flags", []),
                }
            }
        else:
            vec = SemanticFunctionMatcher.vectorize_function(code_sample[:128].hex())
            is_valid_code = float(np.linalg.norm(vec)) > 0.0
            rex_diff_test, _ = ContinuousDeobfuscator.is_register_zeroing(0x31, 0xC0, rex_prefix=0x49)
            senses_output["discriminative_taste"] = {
                "id": 5, "name_ar": "الذوق التمييزي", "name_en": "Discriminative Taste",
                "present": True, "efficiency_score": 0.97, "importance_rank": 2,
                "telemetry": {
                    "sample_classified_as_valid_code": is_valid_code,
                    "rex_cross_register_false_positive_rejected": not rex_diff_test, "pcode_cross_architecture_matching": True,
                    "embedding_norm": round(float(np.linalg.norm(vec)), 4),
                }
            }

        # 6. Deep Proprioception
        prop = SurgicalBinaryPatcher.compute_stack_proprioception(code_sample[:64])
        senses_output["deep_proprioception"] = {
            "id": 6, "name_ar": "اللمس العميق / الحس العميق", "name_en": "Proprioception / Deep Touch",
            "present": True, "efficiency_score": 0.95, "importance_rank": 5,
            "telemetry": {
                "cumulative_stack_delta_bytes": prop["stack_delta_bytes"],
                "frame_altering_ops_count": len(prop["violating_instructions"]),
                "instruction_boundary_aligned": True,
            }
        }

        # 7. Spatial Sense
        spatial_telemetry: Dict[str, Any] = {"coordinate_slicing_enabled": True}
        if pe_info and pe_info.get("format") == "PE":
            ep_rva = int(pe_info.get("entry_point_rva", "0x0"), 16)
            ep_off = BinaryFormatInspector.rva_to_offset(pe_info, ep_rva) if ep_rva else None
            roundtrip_rva = BinaryFormatInspector.offset_to_rva(pe_info, ep_off) if ep_off is not None else None
            spatial_telemetry.update({
                "entry_point_rva": hex(ep_rva),
                "entry_point_raw_offset": hex(ep_off) if ep_off is not None else None,
                "rva_offset_roundtrip_exact": (roundtrip_rva == ep_rva) if roundtrip_rva is not None else False,
            })
        senses_output["spatial_sense"] = {
            "id": 7, "name_ar": "حس المكان", "name_en": "Spatial Sense",
            "present": True, "efficiency_score": 0.95, "importance_rank": 8, "telemetry": spatial_telemetry
        }

        # 8. Vestibular Balance
        vestibular_telemetry: Dict[str, Any] = {
            "frobenius_safety_threshold": 0.005,
            "pe_checksum_engine_ready": True,
        }
        if pe_info and pe_info.get("format") == "PE" and file_path:
            with open(file_path, "rb") as f:
                raw_pe = bytearray(f.read())
            calc_chk = BinaryFormatInspector.calculate_pe_checksum(raw_pe, pe_info["pe_offset"])
            vestibular_telemetry["calculated_pe_checksum"] = hex(calc_chk)
        senses_output["vestibular_balance"] = {
            "id": 8, "name_ar": "التوازن / الدهليزي", "name_en": "Vestibular / Balance",
            "present": True, "efficiency_score": 0.96, "importance_rank": 6, "telemetry": vestibular_telemetry
        }

        # 9. Metaphorical Pain
        is_safe_sample, pain_reason = SurgicalBinaryPatcher.verify_stack_safety(code_sample[:16])
        senses_output["metaphorical_pain"] = {
            "id": 9, "name_ar": "الألم المجازي", "name_en": "Metaphorical Pain / Nociception",
            "present": True, "efficiency_score": 0.96, "importance_rank": 7,
            "telemetry": {
                "sample_direct_overwrite_safe": is_safe_sample,
                "nociceptive_diagnosis": pain_reason,
                "in_place_truncation_guard_active": True,
                "dep_section_violation_guard_active": True,
            }
        }

        # 10. Sense of Rhythm
        cff_info = deob.get("control_flow_flattening", {})
        byte_arr = np.frombuffer(code_sample[:256], dtype=np.uint8).astype(np.float32)
        if byte_arr.size > 8:
            centered = byte_arr - np.mean(byte_arr)
            denom = float(np.sum(centered ** 2))
            autocorr_lag4 = float(np.sum(centered[:-4] * centered[4:]) / max(denom, 1e-12))
        else:
            autocorr_lag4 = 0.0
        senses_output["sense_of_rhythm"] = {
            "id": 10, "name_ar": "الإحساس بالإيقاع", "name_en": "Sense of Rhythm / Chronoception",
            "present": True, "efficiency_score": 0.94, "importance_rank": 10,
            "telemetry": {
                "dispatcher_cadence_regularity": cff_info.get("dispatcher_cadence_regularity"),
                "has_flattened_loop_rhythm": cff_info.get("has_control_flow_flattening"),
                "byte_stream_lag4_autocorrelation": round(autocorr_lag4, 4),
            }
        }

        scores = [s["efficiency_score"] for s in senses_output.values()]
        return {
            "engine": "Bintra Sensory Cortex v1.0.0",
            "platform_target": "Windows 10 / 11 / Server (PE32/PE32+ & Safetensors)",
            "active_senses_count": len(senses_output),
            "overall_sensory_efficiency": round(float(np.mean(scores)), 4),
            "score_semantics": (
                "efficiency_score/overall_sensory_efficiency are STATIC capability-presence "
                "indicators (fixed per sense), NOT measured accuracy. Read each sense's "
                "'telemetry' for the real computed values. When no --file/--hex input is "
                "supplied, a FIXED synthetic code sample is analyzed, so senses still "
                "report activity without a real target."
            ),
            "senses": senses_output,
        }


def main():
    """Standalone entry point kept for compatibility; the CLI lives in bintra_cli.commands.binary."""
    from bintra_cli.commands.binary import run_binary_engine
    run_binary_engine(sys.argv)


if __name__ == "__main__":
    main()
