# -*- coding: utf-8 -*-
"""
Binary Slack Space, PE Overlay, & Document EOF Padding Diagnostic Engine.
Audits binary executables and structured document formats for data residing
beyond official structural boundaries:
1. PE Executables: Dissects file data residing beyond the final PE section
   (Overlay data, Authenticode certificate bundles, embedded installer payloads).
   Detects out-of-bounds truncated PE sections and respects 64KB initial header reads.
2. RTF Documents: Audits trailing bytes beyond the root document closing brace '}',
   handling group depth balancing, escaped braces, and \bin byte streams.
3. JSON & XML Documents: Audits trailing data beyond root boundary tokens via
   dedicated structure-aware parsers.
"""

from __future__ import annotations

import os
import math
import struct
import json
import xml.parsers.expat as _expat
from typing import Dict, Any, Optional


class BinarySlackInspector:
    """
    Forensic inspector for slack space, PE overlays, and document EOF padding.
    """

    MAX_HEADER_READ = 65536  # 64KB bounded header read
    MAX_OVERLAY_SAMPLE = 4 * 1024 * 1024  # 4MB sample limit for overlay analysis
    MAX_DOCUMENT_READ = 50 * 1024 * 1024
    MAX_JSON_READ = 25 * 1024 * 1024

    @classmethod
    def _authorize_read(cls, file_path: str) -> None:
        from security import ExecutionGuard, Capability
        ExecutionGuard.request_access(
            component="evidence_engine",
            operation="inspect_slack_space",
            target=file_path,
            capability=Capability.FILE_READ,
            access_mode="READ",
        )

    @classmethod
    def calculate_entropy(cls, data: bytes) -> float:
        """Calculates Shannon entropy of a byte stream (0.0 to 8.0)."""
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        byte_counts = [0] * 256
        for b in data:
            byte_counts[b] += 1
        for count in byte_counts:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return round(entropy, 4)

    @classmethod
    def inspect_file(cls, file_path: str) -> Dict[str, Any]:
        """
        Inspects any file on disk for slack space, overlays, or trailing bytes.
        Automatically detects file format (PE, RTF, XML, JSON, or Generic).
        """
        cls._authorize_read(file_path)
        if not os.path.exists(file_path):
            return {"status": "error", "error": f"File not found: {file_path}"}

        file_size = os.path.getsize(file_path)
        if file_size == 0:
            return {
                "status": "ok",
                "format": "EMPTY",
                "file_size": 0,
                "has_trailing_slack": False,
                "slack_bytes_count": 0,
                "slack_type": "CLEAN_EXACT_EOF",
                "diagnostic_note": "Empty file (zero bytes)."
            }

        with open(file_path, "rb") as f:
            head = f.read(1024)

        head_no_bom = head[3:] if head.startswith(b"\xef\xbb\xbf") else head
        stripped = head_no_bom.lstrip()
        if head.startswith(b"MZ"):
            return cls.inspect_pe_file(file_path)
        elif head.startswith(b"\x7fELF"):
            return cls.inspect_elf_file(file_path)
        elif head_no_bom.startswith(b"{\\rtf") or head_no_bom.startswith(b"{ \\rtf"):
            return cls.inspect_rtf_file(file_path)
        elif stripped.startswith(b"<?xml") or (stripped.startswith(b"<") and b">" in stripped):
            return cls.inspect_xml_file(file_path)
        elif stripped.startswith(b"{") or stripped.startswith(b"["):
            return cls.inspect_json_file(file_path)
        else:
            return cls.inspect_generic_file(file_path)

    @classmethod
    def inspect_pe_file(cls, file_path: str) -> Dict[str, Any]:
        """
        Dissects a PE executable to determine whether data resides beyond the last section
        or if the file is truncated/corrupt. Reads headers in bounded 64KB blocks.
        """
        cls._authorize_read(file_path)
        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as f:
            hdr_bytes = f.read(cls.MAX_HEADER_READ)

        if len(hdr_bytes) < 64 or not hdr_bytes.startswith(b"MZ"):
            return {"status": "error", "error": "Not a valid PE DOS header."}

        pe_offset = struct.unpack_from("<I", hdr_bytes, 0x3C)[0]
        if pe_offset + 24 > len(hdr_bytes) or hdr_bytes[pe_offset:pe_offset+4] != b"PE\x00\x00":
            return {"status": "error", "error": "Not a valid PE NT signature."}

        machine, num_sections = struct.unpack_from("<HH", hdr_bytes, pe_offset + 4)
        # COFF symbol table (MinGW/unstripped PE): PointerToSymbolTable and
        # NumberOfSymbols live in the COFF header; the table (18 bytes per
        # symbol) is followed by a string table whose first DWORD is its
        # total size including itself. This is a declared, known region
        # beyond the sections, not unmapped overlay data.
        coff_sym_ptr, coff_num_symbols = struct.unpack_from("<II", hdr_bytes, pe_offset + 12)
        size_of_opt_header = struct.unpack_from("<H", hdr_bytes, pe_offset + 20)[0]
        opt_magic = struct.unpack_from("<H", hdr_bytes, pe_offset + 24)[0] if pe_offset + 26 <= len(hdr_bytes) else 0
        is_64bit = (opt_magic == 0x20B)

        # Parse Security Directory (Certificate Table)
        sec_dir_rva = 0
        sec_dir_size = 0
        data_dirs_offset = pe_offset + 24 + (112 if is_64bit else 96)
        # Declared optional-header size AND the bytes actually present must both cover the entry
        # (a truncated file can declare a full optional header it does not contain).
        if pe_offset + 24 + size_of_opt_header >= data_dirs_offset + 40 and data_dirs_offset + 40 <= len(hdr_bytes):
            # Entry 4 is Security Directory (Certificate Table)
            sec_dir_rva, sec_dir_size = struct.unpack_from("<II", hdr_bytes, data_dirs_offset + (4 * 8))

        # Parse Section Headers
        sections_offset = pe_offset + 24 + size_of_opt_header
        max_section_end = 0
        sections_info = []

        for i in range(num_sections):
            sec_hdr = sections_offset + (i * 40)
            if sec_hdr + 40 > len(hdr_bytes):
                break
            sec_name = hdr_bytes[sec_hdr:sec_hdr+8].rstrip(b"\x00").decode("latin1", errors="replace")
            if sec_name.startswith("/") and sec_name[1:].isdigit() and coff_sym_ptr and coff_num_symbols:
                # Long name in COFF string table beyond the 64KB header
                # read (cycle 7); bounded targeted read.
                _st = coff_sym_ptr + coff_num_symbols * 18
                _off = int(sec_name[1:])
                if 0 < _st + 4 <= file_size and _off >= 4:
                    with open(file_path, "rb") as _f:
                        _f.seek(_st)
                        _raw = _f.read(4)
                        if len(_raw) == 4:
                            _sz = struct.unpack("<I", _raw)[0]
                            if _off < _sz <= file_size - _st:
                                _f.seek(_st + _off)
                                _name = _f.read(min(256, _sz - _off)).split(b"\x00")[0]
                                if _name:
                                    sec_name = _name.decode("latin1", errors="replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", hdr_bytes, sec_hdr + 8)
            # PointerToRawData==0 means the section has no data in the file
            # (e.g. .bss); counting raw_size from offset 0 would invent a
            # section end inside the headers (cycle-4 ground truth).
            sec_end = (raw_ptr + raw_size) if (raw_size > 0 and raw_ptr > 0) else 0
            if sec_end > max_section_end:
                max_section_end = sec_end
            sections_info.append({
                "name": sec_name,
                "raw_offset": raw_ptr,
                "raw_size": raw_size,
                "raw_end": sec_end
            })

        section_table_truncated = len(sections_info) < num_sections

        # The section table itself is cut off by EOF: the headers are truncated, so no
        # "clean" verdict can be given regardless of the (partial) section bounds parsed.
        declared_table_end = sections_offset + num_sections * 40
        if num_sections > 0 and declared_table_end > file_size:
            return {
                "status": "anomaly",
                "format": "PE32+" if is_64bit else "PE32",
                "file_size": file_size,
                "sections_count": num_sections,
                "sections_parsed": len(sections_info),
                "section_table_truncated": section_table_truncated,
                "max_section_end_offset": max_section_end,
                "has_trailing_slack": False,
                "is_truncated": True,
                "missing_bytes_count": max(declared_table_end, max_section_end) - file_size,
                "slack_bytes_count": 0,
                "slack_offset": None,
                "slack_entropy": 0.0,
                "slack_type": "TRUNCATED_PE_HEADERS",
                "diagnostic_note": (
                    f"Corrupt or truncated PE: the section table ({num_sections} entries) ends at offset "
                    f"{declared_table_end}, beyond the physical file size of {file_size} bytes."
                ),
                "sections": sections_info
            }

        # Defect P1: Check for truncated PE sections extending beyond physical file size
        if max_section_end > file_size:
            missing_count = max_section_end - file_size
            return {
                "status": "anomaly",
                "format": "PE32+" if is_64bit else "PE32",
                "file_size": file_size,
                "sections_count": num_sections,
                "section_table_truncated": section_table_truncated,
                "max_section_end_offset": max_section_end,
                "has_trailing_slack": False,
                "is_truncated": True,
                "missing_bytes_count": missing_count,
                "slack_bytes_count": 0,
                "slack_offset": None,
                "slack_entropy": 0.0,
                "slack_type": "TRUNCATED_PE_SECTION_OUT_OF_BOUNDS",
                "diagnostic_note": (
                    f"Corrupt or truncated PE: section table declares raw section boundaries extending to "
                    f"offset {max_section_end}, exceeding physical file size of {file_size} bytes "
                    f"(missing {missing_count} bytes)."
                ),
                "sections": sections_info
            }

        # Structural end includes the headers themselves: a PE with zero
        # sections previously reported CLEAN_EXACT_EOF for any file size
        # because max_section_end stayed 0 (cycle-4 ground truth).
        headers_end = sections_offset + num_sections * 40
        structural_end = max(max_section_end, headers_end)
        has_overlay = file_size > structural_end
        overlay_size = file_size - structural_end if has_overlay else 0
        max_section_end = structural_end
        overlay_bytes = b""
        if has_overlay:
            with open(file_path, "rb") as f:
                f.seek(max_section_end)
                overlay_bytes = f.read(cls.MAX_OVERLAY_SAMPLE)

        overlay_sample_truncated = overlay_size > len(overlay_bytes)
        entropy = cls.calculate_entropy(overlay_bytes)
        slack_type = "CLEAN_EXACT_EOF"
        diagnostic_note = "File ends precisely at last section boundary."
        extra_pe_fields: Dict[str, Any] = {}

        # Resolve the declared COFF symbol/string table region, if any, so
        # it is never reported as unmapped overlay (cycle-2 ground truth:
        # bench/target.exe overlay of 40236 bytes is exactly this table).
        coff_region = None
        if coff_sym_ptr > 0 and coff_num_symbols > 0:
            sym_end = coff_sym_ptr + coff_num_symbols * 18
            if sym_end + 4 <= file_size:
                with open(file_path, "rb") as f:
                    f.seek(sym_end)
                    str_size = struct.unpack("<I", f.read(4))[0]
                # String table size includes its own 4-byte size field and
                # must stay inside the file; otherwise the header claim is
                # not trusted as a known region.
                if 4 <= str_size and sym_end + str_size <= file_size:
                    coff_region = {
                        "offset": coff_sym_ptr,
                        "symbol_count": coff_num_symbols,
                        "symbol_table_bytes": coff_num_symbols * 18,
                        "string_table_bytes": str_size,
                        "total_bytes": (sym_end + str_size) - coff_sym_ptr,
                        "end_offset": sym_end + str_size,
                    }
                    extra_pe_fields["coff_symbol_table"] = coff_region

        coff_classified = False
        if has_overlay and coff_region and coff_region["offset"] == max_section_end:
            known = coff_region["total_bytes"]
            unknown = overlay_size - known
            if unknown >= 0:
                coff_classified = True
                extra_pe_fields["known_overlay_bytes"] = known
                extra_pe_fields["unknown_overlay_bytes"] = unknown
                if unknown == 0:
                    slack_type = "PE_COFF_SYMBOL_TABLE_REGION"
                    diagnostic_note = (
                        f"Data beyond sections is the declared COFF symbol table "
                        f"({coff_region['symbol_count']} symbols, {known} bytes including "
                        f"string table), not unmapped overlay."
                    )
                else:
                    slack_type = "PE_COFF_SYMBOL_TABLE_WITH_TRAILING_SLACK"
                    diagnostic_note = (
                        f"Declared COFF symbol table ({known} bytes) is followed by "
                        f"{unknown} bytes of unmapped trailing data."
                    )

        if has_overlay and not coff_classified:
            # Check if overlay matches Security Directory region (Certificate Table)
            if sec_dir_size > 0 and sec_dir_rva == max_section_end and sec_dir_size <= overlay_size:
                if sec_dir_size == overlay_size:
                    slack_type = "PE_CERTIFICATE_TABLE_REGION_DETECTED"
                    if len(overlay_bytes) >= 8:
                        dwLength, wRevision, wCertType = struct.unpack_from("<IHH", overlay_bytes, 0)
                        if dwLength <= overlay_size and wCertType in (0x0001, 0x0002):
                            diagnostic_note = (
                                f"Overlay matches PE Security Directory entry with WIN_CERTIFICATE structure "
                                f"(dwLength={dwLength}, type={hex(wCertType)}). "
                                f"Full cryptographic signature validation deferred to signature engine."
                            )
                        else:
                            diagnostic_note = (
                                f"Overlay matches PE Security Directory ({overlay_size} bytes), but WIN_CERTIFICATE "
                                f"structure is non-standard (dwLength={dwLength}, type={hex(wCertType)})."
                            )
                    else:
                        diagnostic_note = f"Overlay matches Security Directory entry ({overlay_size} bytes)."
                else:
                    post_cert_size = overlay_size - sec_dir_size
                    post_cert_sample = overlay_bytes[sec_dir_size:] if len(overlay_bytes) > sec_dir_size else b""
                    post_cert_entropy = cls.calculate_entropy(post_cert_sample)
                    slack_type = "PE_CERTIFICATE_WITH_TRAILING_SLACK"
                    extra_pe_fields["post_certificate_slack_bytes"] = post_cert_size
                    extra_pe_fields["post_certificate_entropy"] = post_cert_entropy
                    diagnostic_note = (
                        f"PE Security Directory ({sec_dir_size} bytes) is followed by {post_cert_size} bytes "
                        f"of unmapped trailing data beyond certificate boundary (entropy={post_cert_entropy})."
                    )
            elif overlay_bytes.startswith(b"\xef\xbe\xad\xde"):
                slack_type = "PE_INSTALLER_NSIS"
                diagnostic_note = "Overlay contains Nullsoft Scriptable Install System (NSIS) payload."
            elif b"Inno Setup" in overlay_bytes[:256]:
                slack_type = "PE_INSTALLER_INNO"
                diagnostic_note = "Overlay contains Inno Setup installation payload."
            elif overlay_bytes.startswith(b"7z\xbc\xaf\x27\x1c"):
                slack_type = "PE_OVERLAY_7ZIP_ARCHIVE"
                diagnostic_note = "Overlay contains embedded 7-Zip compressed archive."
            elif overlay_bytes.startswith(b"PK\x03\x04"):
                slack_type = "PE_OVERLAY_ZIP_ARCHIVE"
                diagnostic_note = "Overlay contains embedded ZIP archive."
            elif not overlay_sample_truncated and overlay_bytes and not any(overlay_bytes):
                slack_type = "PE_ZERO_PADDING_SLACK"
                diagnostic_note = f"Overlay contains {overlay_size} zero-padding alignment bytes."
            elif entropy > 7.2:
                slack_type = "HIGH_ENTROPY_OVERLAY"
                diagnostic_note = f"High-entropy unmapped payload detected ({overlay_size} bytes, entropy={entropy}). Byte frequencies alone do not identify the content."
            else:
                slack_type = "UNMAPPED_PE_OVERLAY"
                diagnostic_note = f"Unmapped data detected beyond section headers ({overlay_size} bytes, entropy={entropy})."

        res = {
            "status": "ok",
            "format": "PE32+" if is_64bit else "PE32",
            "file_size": file_size,
            "sections_count": num_sections,
            "sections_parsed": len(sections_info),
            "section_table_truncated": section_table_truncated,
            "max_section_end_offset": max_section_end,
            "has_trailing_slack": has_overlay,
            "is_truncated": False,
            "overlay_sample_truncated": overlay_sample_truncated,
            "slack_bytes_count": overlay_size,
            "slack_offset": max_section_end if has_overlay else None,
            "slack_entropy": entropy,
            "slack_type": slack_type,
            "diagnostic_note": diagnostic_note,
            "sections": sections_info
        }
        res.update(extra_pe_fields)
        # Unmapped gaps between covered regions (headers, section raw data,
        # certificate table, COFF symbol table). Alignment padding is
        # normally zero; nonzero gap bytes are hidden slack even when the
        # file ends exactly at the last section (cycle-4 ground truth: a
        # marker planted between headers and .text was invisible).
        covered = [(0, min(headers_end, file_size))]
        for sec in sections_info:
            if sec["raw_offset"] > 0 and sec["raw_size"] > 0:
                covered.append((sec["raw_offset"], min(sec["raw_end"], file_size)))
        if sec_dir_size > 0 and sec_dir_rva > 0:
            covered.append((sec_dir_rva, min(sec_dir_rva + sec_dir_size, file_size)))
        if coff_region:
            covered.append((coff_region["offset"], min(coff_region["end_offset"], file_size)))
        covered.sort()
        gaps = []
        cursor = 0
        for gap_start, gap_end in covered:
            if gap_start > cursor:
                gaps.append((cursor, gap_start))
            cursor = max(cursor, gap_end)
        gap_reports = []
        nonzero_gap_bytes = 0
        for gap_start, gap_end in gaps:
            sample_len = min(gap_end - gap_start, cls.MAX_OVERLAY_SAMPLE)
            with open(file_path, "rb") as f:
                f.seek(gap_start)
                sample = f.read(sample_len)
            nonzero = sum(1 for b in sample if b)
            nonzero_gap_bytes += nonzero
            gap_reports.append({
                "offset": gap_start,
                "size": gap_end - gap_start,
                "nonzero_bytes_sampled": nonzero,
                "sample_truncated": sample_len < gap_end - gap_start,
            })
        res["unmapped_gaps"] = gap_reports
        res["unmapped_gap_bytes"] = sum(g["size"] for g in gap_reports)
        res["nonzero_gap_bytes_sampled"] = nonzero_gap_bytes
        if nonzero_gap_bytes > 0 and not has_overlay:
            res["has_trailing_slack"] = True
            res["slack_type"] = "PE_UNMAPPED_GAP_SLACK"
            res["diagnostic_note"] = (
                f"File ends at the last section, but {nonzero_gap_bytes} nonzero byte(s) "
                f"sit in {len(gap_reports)} unmapped gap(s) between headers/sections."
            )
        return res

    @classmethod
    def inspect_elf_file(cls, file_path: str) -> Dict[str, Any]:
        """
        ELF overlay/truncation audit. Structural end is the maximum of the
        ELF header, program/section header tables, non-NOBITS section file
        ranges, and segment file ranges. Bytes beyond it are overlay;
        declared ranges beyond EOF are truncation. Handles ELF32/64 in
        either endianness; extended section numbering (e_shnum==0 with the
        real count in section[0].sh_size) is honoured.
        """
        cls._authorize_read(file_path)
        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as f:
            head = f.read(64)
        if len(head) < 16 or not head.startswith(b"\x7fELF"):
            return {"status": "error", "error": "Not a valid ELF header."}
        ei_class, ei_data = head[4], head[5]
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            return {"status": "error", "error": f"Invalid ELF class/data encoding ({ei_class}/{ei_data})."}
        is_64 = ei_class == 2
        en = "<" if ei_data == 1 else ">"
        ehsize = 64 if is_64 else 52
        if file_size < ehsize:
            return {
                "status": "anomaly", "format": "ELF64" if is_64 else "ELF32",
                "file_size": file_size, "is_truncated": True,
                "missing_bytes_count": ehsize - file_size,
                "has_trailing_slack": False, "slack_bytes_count": 0,
                "slack_offset": None, "slack_entropy": 0.0,
                "slack_type": "TRUNCATED_ELF_HEADER",
                "diagnostic_note": f"ELF header needs {ehsize} bytes, file has {file_size}.",
            }
        if is_64:
            e_phoff, e_shoff = struct.unpack_from(en + "QQ", head, 0x20)
            e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(en + "HHHHH", head, 0x34)
        else:
            e_phoff, e_shoff = struct.unpack_from(en + "II", head, 0x1C)
            e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(en + "HHHHH", head, 0x28)

        def read_at(offset: int, size: int) -> bytes:
            with open(file_path, "rb") as f:
                f.seek(offset)
                return f.read(size)

        # Extended numbering: real counts live in section header 0.
        if e_shoff and e_shentsize and (e_shnum == 0 or e_phnum == 0xFFFF):
            sh0 = read_at(e_shoff, e_shentsize)
            if len(sh0) >= (40 if is_64 else 36):
                if is_64:
                    sh_size = struct.unpack_from(en + "Q", sh0, 32)[0]
                    sh_link = struct.unpack_from(en + "I", sh0, 40)[0] if len(sh0) >= 44 else 0
                else:
                    sh_size = struct.unpack_from(en + "I", sh0, 20)[0]
                    sh_link = struct.unpack_from(en + "I", sh0, 24)[0]
                if e_shnum == 0:
                    e_shnum = sh_size
                if e_phnum == 0xFFFF:
                    e_phnum = sh_link

        structural_end = max(ehsize, e_ehsize or 0)
        declared_end = structural_end
        sections_parsed = 0
        if e_phoff and e_phentsize and e_phnum:
            declared_end = max(declared_end, e_phoff + e_phentsize * e_phnum)
            table = read_at(e_phoff, min(e_phentsize * e_phnum, 8 * 1024 * 1024))
            for i in range(min(e_phnum, len(table) // e_phentsize)):
                ph = table[i * e_phentsize:(i + 1) * e_phentsize]
                if is_64 and len(ph) >= 40:
                    p_offset, p_filesz = struct.unpack_from(en + "QQ", ph, 8)[0], struct.unpack_from(en + "Q", ph, 32)[0]
                elif not is_64 and len(ph) >= 20:
                    p_offset, p_filesz = struct.unpack_from(en + "II", ph, 4)[0], struct.unpack_from(en + "I", ph, 16)[0]
                else:
                    continue
                if p_filesz:
                    declared_end = max(declared_end, p_offset + p_filesz)
        if e_shoff and e_shentsize and e_shnum:
            declared_end = max(declared_end, e_shoff + e_shentsize * e_shnum)
            table = read_at(e_shoff, min(e_shentsize * e_shnum, 16 * 1024 * 1024))
            for i in range(min(e_shnum, len(table) // e_shentsize)):
                sh = table[i * e_shentsize:(i + 1) * e_shentsize]
                if is_64 and len(sh) >= 40:
                    sh_type = struct.unpack_from(en + "I", sh, 4)[0]
                    sh_offset, sh_size = struct.unpack_from(en + "QQ", sh, 24)
                elif not is_64 and len(sh) >= 24:
                    sh_type = struct.unpack_from(en + "I", sh, 4)[0]
                    sh_offset, sh_size = struct.unpack_from(en + "II", sh, 16)
                else:
                    continue
                sections_parsed += 1
                if sh_type != 8 and sh_size:  # SHT_NOBITS occupies no file bytes
                    declared_end = max(declared_end, sh_offset + sh_size)
        structural_end = declared_end

        if structural_end > file_size:
            return {
                "status": "anomaly", "format": "ELF64" if is_64 else "ELF32",
                "file_size": file_size, "sections_count": e_shnum,
                "sections_parsed": sections_parsed,
                "structural_end_offset": structural_end,
                "has_trailing_slack": False, "is_truncated": True,
                "missing_bytes_count": structural_end - file_size,
                "slack_bytes_count": 0, "slack_offset": None, "slack_entropy": 0.0,
                "slack_type": "TRUNCATED_ELF_STRUCTURE_OUT_OF_BOUNDS",
                "diagnostic_note": (
                    f"Declared ELF structures end at {structural_end}, beyond the "
                    f"physical file size of {file_size} bytes."
                ),
            }
        overlay_size = file_size - structural_end
        overlay_bytes = read_at(structural_end, min(overlay_size, cls.MAX_OVERLAY_SAMPLE)) if overlay_size else b""
        entropy = cls.calculate_entropy(overlay_bytes)
        if overlay_size == 0:
            slack_type, note = "CLEAN_EXACT_EOF", "File ends precisely at the last ELF structural boundary."
        elif not overlay_bytes.strip(b"\x00") and overlay_size <= len(overlay_bytes):
            slack_type, note = "ELF_ZERO_PADDING_SLACK", f"Overlay contains {overlay_size} zero-padding bytes."
        elif entropy > 7.0:
            slack_type, note = "SUSPICIOUS_HIGH_ENTROPY_OVERLAY", f"High-entropy unmapped payload beyond ELF structures ({overlay_size} bytes, entropy={entropy})."
        else:
            slack_type, note = "UNMAPPED_ELF_OVERLAY", f"Unmapped data beyond ELF structures ({overlay_size} bytes, entropy={entropy})."
        return {
            "status": "ok", "format": "ELF64" if is_64 else "ELF32",
            "file_size": file_size, "sections_count": e_shnum,
            "sections_parsed": sections_parsed, "segments_count": e_phnum,
            "structural_end_offset": structural_end,
            "max_section_end_offset": structural_end,
            "has_trailing_slack": overlay_size > 0, "is_truncated": False,
            "overlay_sample_truncated": overlay_size > len(overlay_bytes),
            "slack_bytes_count": overlay_size,
            "slack_offset": structural_end if overlay_size else None,
            "slack_entropy": entropy, "slack_type": slack_type,
            "diagnostic_note": note,
        }

    @classmethod
    def find_rtf_root_close_brace(cls, data: bytes) -> Optional[int]:
        r"""
        Finds the exact byte index of the root RTF closing brace '}' that balances
        the opening brace of the document, properly handling:
        1. Escaped braces: '\{', '\}', and escaped backslash '\\'.
        2. RTF groups: tracks nesting depth starting from root group.
        3. Binary data streams: '\bin<N>' where N bytes follow and must not be parsed.
        Returns the index of the root closing '}', or None if unbalanced/malformed.
        """
        n = len(data)
        idx = 0
        while idx < n and data[idx] in (0x20, 0x09, 0x0D, 0x0A):
            idx += 1
        if idx >= n or data[idx] != ord(b"{"):
            return None

        depth = 0
        while idx < n:
            b = data[idx]
            if b == ord(b"\\"):
                if idx + 1 < n:
                    next_b = data[idx + 1]
                    if next_b in (ord(b"{"), ord(b"}"), ord(b"\\")):
                        idx += 2
                        continue
                    # Check for \bin keyword
                    if data[idx:idx+4] == b"\\bin":
                        k = idx + 4
                        while k < n and (data[k] == ord(b" ") or (ord(b"0") <= data[k] <= ord(b"9"))):
                            k += 1
                        digit_str = data[idx+4:k].strip()
                        if digit_str.isdigit():
                            bin_len = int(digit_str)
                            idx = k
                            if idx < n and data[idx] in (0x20, 0x0D, 0x0A):
                                idx += 1
                            idx += bin_len
                            continue
                idx += 1
                continue
            elif b == ord(b"{"):
                depth += 1
                idx += 1
            elif b == ord(b"}"):
                depth -= 1
                if depth == 0:
                    return idx
                idx += 1
            else:
                idx += 1
        return None

    @classmethod
    def inspect_rtf_file(cls, file_path: str) -> Dict[str, Any]:
        """
        Audits an RTF document for data residing beyond the root document closing brace '}'.
        Uses group-balancing lexer accounting for escapes and binary \bin blocks.
        """
        cls._authorize_read(file_path)
        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as f:
            data = f.read(cls.MAX_DOCUMENT_READ)

        sample_truncated = file_size > len(data)
        malformed_unbalanced = False
        root_brace_idx = cls.find_rtf_root_close_brace(data)
        if root_brace_idx is None:
            # Fallback to last closing brace with explicit unbalanced warning
            malformed_unbalanced = True
            last_brace_idx = data.rfind(b"}")
            if last_brace_idx == -1:
                return {
                    "status": "warning",
                    "format": "RTF",
                    "file_size": file_size,
                    "sample_truncated": sample_truncated,
                    "has_trailing_slack": False,
                    "slack_bytes_count": 0,
                    "slack_type": "MALFORMED_NO_CLOSING_BRACE",
                    "diagnostic_note": "Document lacks closing brace '}'."
                }
            root_brace_idx = last_brace_idx

        trailing_data = data[root_brace_idx + 1:]
        actual_trailing_bytes = max(len(trailing_data), file_size - (root_brace_idx + 1))
        has_trailing = actual_trailing_bytes > 0
        entropy = cls.calculate_entropy(trailing_data)

        status_val = "warning" if malformed_unbalanced else "ok"
        slack_type = "CLEAN_EXACT_EOF"
        diagnostic_note = "Document terminates cleanly at root closing brace."
        if malformed_unbalanced:
            diagnostic_note = (
                "RTF group braces are unbalanced; evaluated trailing bytes relative to last '}'."
            )

        if len(trailing_data) > 0:
            if trailing_data in (b"\x00", b"\r\n\x00", b"\n\x00") and not sample_truncated:
                slack_type = "MFC_STREAM_NULL_TERMINATOR"
                diagnostic_note = (
                    "Document terminates with standard MFC/RichEdit trailing NUL (0x00) byte. "
                    "Characteristic of WordPad/MFC CRichEditDoc stream serialization."
                )
            elif not sample_truncated and all(b in (0x00, 0x20, 0x09, 0x0D, 0x0A) for b in trailing_data):
                if 0x00 in trailing_data:
                    slack_type = "TRAILING_NUL_AND_WHITESPACE"
                    diagnostic_note = "Document contains trailing NUL (0x00) alongside whitespace/newlines."
                else:
                    slack_type = "TRAILING_WHITESPACE"
                    diagnostic_note = "Document contains benign trailing whitespace/newlines."
            elif any(b not in (0x00, 0x20, 0x09, 0x0D, 0x0A) for b in trailing_data):
                slack_type = "SUSPICIOUS_UNMAPPED_DOCUMENT_SLACK"
                diagnostic_note = (
                    f"Unexpected unmapped data detected after root closing brace "
                    f"({actual_trailing_bytes} bytes, entropy={entropy})."
                )
            else:
                status_val = "partial"
                slack_type = "SCAN_INCOMPLETE_TRUNCATED_SAMPLE"
                diagnostic_note = (
                    f"Sample truncated at {len(data)} of {file_size} bytes; "
                    f"{actual_trailing_bytes} trailing bytes remain beyond root closing brace."
                )
        elif sample_truncated:
            status_val = "partial"
            slack_type = "SCAN_INCOMPLETE_TRUNCATED_SAMPLE"
            diagnostic_note = (
                f"Sample truncated at {len(data)} of {file_size} bytes; "
                f"{actual_trailing_bytes} bytes after root closing brace could not be fully scanned."
            )

        return {
            "status": status_val,
            "format": "RTF",
            "file_size": file_size,
            "sample_truncated": sample_truncated,
            "malformed_unbalanced_braces": malformed_unbalanced,
            "root_closing_brace_offset": root_brace_idx,
            "has_trailing_slack": has_trailing,
            "slack_bytes_count": actual_trailing_bytes,
            "slack_entropy": entropy,
            "slack_tail_hex": [hex(b) for b in trailing_data[:16]],
            "slack_type": slack_type,
            "diagnostic_note": diagnostic_note
        }

    @classmethod
    def inspect_json_file(cls, file_path: str) -> Dict[str, Any]:
        """
        Audits a JSON document for trailing data beyond the root structure using raw_decode.
        """
        cls._authorize_read(file_path)
        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as f:
            raw_bytes = f.read(cls.MAX_JSON_READ)
        sample_truncated = file_size > len(raw_bytes)
        text = raw_bytes.decode("utf-8", errors="replace")

        decoder = json.JSONDecoder()
        try:
            no_bom = text[1:] if text.startswith("\ufeff") else text
            bom_len = len(text) - len(no_bom)
            stripped_text = no_bom.lstrip()
            _, end_idx = decoder.raw_decode(stripped_text)
            leading_ws = len(no_bom) - len(stripped_text)
            root_end_pos = bom_len + leading_ws + end_idx
            root_end_byte_offset = len(text[:root_end_pos].encode("utf-8"))
            trailing_text = text[root_end_pos:]
            trailing_bytes = trailing_text.encode("utf-8")
            actual_trailing_bytes = max(len(trailing_bytes), file_size - root_end_byte_offset)
            has_trailing = actual_trailing_bytes > 0
            entropy = cls.calculate_entropy(trailing_bytes)

            status_val = "ok"
            slack_type = "CLEAN_EXACT_EOF"
            diagnostic_note = "JSON document terminates cleanly at root object/array boundary."
            if trailing_text.strip() != "":
                slack_type = "SUSPICIOUS_UNMAPPED_DOCUMENT_SLACK"
                diagnostic_note = (
                    f"Unexpected trailing data detected after JSON root "
                    f"({actual_trailing_bytes} bytes, entropy={entropy})."
                )
            elif sample_truncated:
                status_val = "partial"
                slack_type = "SCAN_INCOMPLETE_TRUNCATED_SAMPLE"
                diagnostic_note = (
                    f"JSON scan truncated at {len(raw_bytes)} of {file_size} bytes; "
                    f"{actual_trailing_bytes} unscanned bytes remain after root JSON boundary."
                )
            elif has_trailing:
                slack_type = "TRAILING_WHITESPACE"
                diagnostic_note = "Document contains benign trailing whitespace/newlines."

            return {
                "status": status_val,
                "format": "JSON",
                "file_size": file_size,
                "sample_truncated": sample_truncated,
                "root_end_offset": root_end_pos,
                "root_end_byte_offset": root_end_byte_offset,
                "has_trailing_slack": has_trailing,
                "slack_bytes_count": actual_trailing_bytes,
                "slack_entropy": entropy,
                "slack_tail_hex": [hex(b) for b in trailing_bytes[:16]],
                "slack_type": slack_type,
                "diagnostic_note": diagnostic_note
            }
        except Exception as e:
            return {
                "status": "partial" if sample_truncated else "warning",
                "format": "JSON",
                "file_size": file_size,
                "sample_truncated": sample_truncated,
                "has_trailing_slack": False,
                "slack_bytes_count": 0,
                "slack_type": "SCAN_INCOMPLETE_TRUNCATED_DOCUMENT" if sample_truncated else "MALFORMED_JSON_PARSE_ERROR",
                "diagnostic_note": (
                    f"JSON root incomplete within {len(raw_bytes)}-byte read limit (file_size={file_size}): {e}"
                    if sample_truncated
                    else f"JSON syntax parse error: {e}"
                ),
            }

    @classmethod
    def inspect_xml_file(cls, file_path: str) -> Dict[str, Any]:
        """Audits XML document for trailing bytes beyond the root closing tag via Expat."""
        cls._authorize_read(file_path)
        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as f:
            data = f.read(cls.MAX_DOCUMENT_READ)
        sample_truncated = file_size > len(data)

        parser = _expat.ParserCreate()
        depth = 0
        root_end_cb_idx: Optional[int] = None
        parse_err: Optional[Exception] = None

        def _on_start(_name, _attrs):
            nonlocal depth
            depth += 1

        def _on_end(_name):
            nonlocal depth, root_end_cb_idx
            depth -= 1
            if depth == 0 and root_end_cb_idx is None:
                root_end_cb_idx = parser.CurrentByteIndex

        parser.StartElementHandler = _on_start
        parser.EndElementHandler = _on_end
        try:
            parser.Parse(data, True)
        except _expat.ExpatError as exc:
            parse_err = exc

        if root_end_cb_idx is None:
            return {
                "status": "partial" if sample_truncated else "warning",
                "format": "XML",
                "file_size": file_size,
                "sample_truncated": sample_truncated,
                "has_trailing_slack": False,
                "slack_bytes_count": 0,
                "slack_type": "SCAN_INCOMPLETE_TRUNCATED_DOCUMENT" if sample_truncated else "MALFORMED_XML_PARSE_ERROR",
                "diagnostic_note": (
                    f"XML root incomplete within {len(data)}-byte read limit (file_size={file_size})."
                    if sample_truncated
                    else (f"XML syntax parse error before root element completion: {parse_err}" if parse_err else "Document lacks complete XML root element.")
                ),
            }

        # For </tag>, Expat reports start of closing tag; for <tag/>, index already points past '/>'.
        if root_end_cb_idx < len(data) and data[root_end_cb_idx:root_end_cb_idx + 2] == b"</":
            gt_pos = data.find(b">", root_end_cb_idx)
            root_close_end = (gt_pos + 1) if gt_pos != -1 else root_end_cb_idx
        else:
            root_close_end = root_end_cb_idx

        trailing = data[root_close_end:]
        actual_trailing_bytes = max(len(trailing), file_size - root_close_end)
        has_trailing = actual_trailing_bytes > 0
        entropy = cls.calculate_entropy(trailing)
        status_val = "ok"
        slack_type = "CLEAN_EXACT_EOF"
        diagnostic_note = "XML terminates cleanly at root element."

        if len(trailing) > 0:
            if not sample_truncated and all(b in (0x20, 0x09, 0x0D, 0x0A) for b in trailing):
                slack_type = "TRAILING_WHITESPACE"
                diagnostic_note = "Benign trailing whitespace after XML root tag."
            elif not sample_truncated and parse_err is None and trailing.lstrip().startswith(b"<!--"):
                slack_type = "TRAILING_XML_EPILOG"
                diagnostic_note = f"Valid trailing XML comment/processing-instruction epilog ({len(trailing)} bytes)."
            elif any(b not in (0x20, 0x09, 0x0D, 0x0A) for b in trailing):
                slack_type = "SUSPICIOUS_UNMAPPED_DOCUMENT_SLACK"
                diagnostic_note = f"Unexpected data detected after XML root element ({actual_trailing_bytes} bytes, entropy={entropy})."
            else:
                status_val = "partial"
                slack_type = "SCAN_INCOMPLETE_TRUNCATED_SAMPLE"
                diagnostic_note = (
                    f"XML scan truncated at {len(data)} of {file_size} bytes; "
                    f"{actual_trailing_bytes} bytes remain after XML root element."
                )
        elif sample_truncated:
            status_val = "partial"
            slack_type = "SCAN_INCOMPLETE_TRUNCATED_SAMPLE"
            diagnostic_note = (
                f"XML scan truncated at {len(data)} of {file_size} bytes; "
                f"{actual_trailing_bytes} unscanned bytes remain after XML root element."
            )

        return {
            "status": status_val,
            "format": "XML",
            "file_size": file_size,
            "sample_truncated": sample_truncated,
            "root_closing_tag_offset": root_close_end - 1 if root_close_end > 0 else 0,
            "root_end_byte_offset": root_close_end,
            "has_trailing_slack": has_trailing,
            "slack_bytes_count": actual_trailing_bytes,
            "slack_entropy": entropy,
            "slack_tail_hex": [hex(b) for b in trailing[:16]],
            "slack_type": slack_type,
            "diagnostic_note": diagnostic_note
        }

    @classmethod
    def inspect_generic_file(cls, file_path: str) -> Dict[str, Any]:
        """Fallback inspector for unformatted binaries."""
        cls._authorize_read(file_path)
        file_size = os.path.getsize(file_path)
        with open(file_path, "rb") as f:
            data = f.read(cls.MAX_OVERLAY_SAMPLE)

        sample_truncated = file_size > len(data)
        entropy = cls.calculate_entropy(data)
        return {
            "status": "partial" if sample_truncated else "ok",
            "format": "GENERIC_BINARY",
            "file_size": file_size,
            "sample_truncated": sample_truncated,
            "has_trailing_slack": False,
            "slack_bytes_count": 0,
            "slack_entropy": entropy,
            # No known structure => no structural EOF boundary exists, so a
            # clean-EOF verdict would be fabricated (cycle-4: an ELF with a
            # 37-byte overlay reported CLEAN_EXACT_EOF through this path).
            "slack_determinable": False,
            "slack_type": "SCAN_INCOMPLETE_TRUNCATED_SAMPLE" if sample_truncated else "UNKNOWN_STRUCTURE_NO_EOF_BOUNDARY",
            "diagnostic_note": (
                f"Generic binary stream sample truncated at {len(data)} of {file_size} bytes (entropy={entropy})."
                if sample_truncated
                else f"Generic binary stream analyzed ({file_size} bytes, entropy={entropy}); "
                     "format has no known structural boundary, so trailing slack cannot be determined."
            ),
        }
