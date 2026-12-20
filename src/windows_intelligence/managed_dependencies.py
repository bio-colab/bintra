"""Bounded ECMA-335 metadata inspection. Never load or execute target assemblies."""
import os
import re
import struct
from pathlib import Path

from binary_neural_engine import BinaryFormatInspector
from security._win32 import open_read


def _streams(data):
    if data[:4] != b"BSJB":
        raise ValueError("Invalid CLI metadata signature")
    cursor = (16 + struct.unpack_from("<I", data, 12)[0] + 3) & ~3
    count = struct.unpack_from("<H", data, cursor + 2)[0]
    cursor += 4
    if count > 64:
        raise ValueError("Too many metadata streams")
    streams = {}
    for _ in range(count):
        start, length = struct.unpack_from("<II", data, cursor)
        cursor += 8
        end = data.index(b"\0", cursor, cursor + 32)
        name = data[cursor:end]
        cursor = (end + 4) & ~3
        if start + length > len(data) or name in streams:
            raise ValueError("Invalid stream directory")
        streams[name] = memoryview(data)[start:start + length]
    if b"#~" not in streams or b"#Strings" not in streams:
        raise ValueError("Unsupported or missing metadata tables")
    return streams


def metadata_tables(data):
    """Locate metadata rows through AssemblyRef (ECMA-335 II.22)."""
    streams = _streams(data)
    tables, strings = streams[b"#~"], bytes(streams[b"#Strings"])
    flags, mask = struct.unpack_from("<BxQ", tables, 6)
    if flags & 0x48:
        raise ValueError("Unsupported metadata flags")
    s, g, b = (4 if flags & bit else 2 for bit in (1, 2, 4))
    rows = [0] * 64
    pos = 24
    for i in range(64):
        if mask & (1 << i):
            rows[i] = struct.unpack_from("<I", tables, pos)[0]
            pos += 4
    if rows[32] != 1 or rows[35] > 512:
        raise ValueError("Invalid assembly count or reference budget exceeded")

    def width(*ids, bits=0):
        return 4 if max(rows[i] for i in ids) >= (1 << (16 - bits)) else 2

    typedef = width(2, 1, 27, bits=2)
    method = width(6, 10, bits=1)
    attr = width(6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35,
                 38, 39, 40, 42, 44, 43, bits=5)
    sizes = [
        2+s+3*g, width(0,26,35,1,bits=2)+2*s, 4+2*s+typedef+width(4)+width(6),
        width(4), 2+s+b, width(6), 8+s+b+width(8), width(8), 4+s, width(2)+typedef,
        width(2,1,26,6,27,bits=3)+s+b, 2+width(4,8,23,bits=2)+b,
        attr+width(6,10,bits=3)+b, width(4,8,bits=1)+b, 2+width(2,6,32,bits=2)+b,
        6+width(2), 4+width(4), b, width(2)+width(20), width(20), 2+s+typedef,
        width(2)+width(23), width(23), 2+s+b, 2+width(6)+width(20,23,bits=1),
        width(2)+2*method, s, b, 2+width(4,6,bits=1)+s+width(26), 4+width(4),
        8, 4, 16+b+2*s, 4, 12, 12+2*b+2*s,
    ]
    offsets = []
    for i, size in enumerate(sizes):
        offsets.append(pos)
        pos += rows[i] * size
    if pos > len(tables):
        raise ValueError("Truncated assembly metadata")
    return tables, strings, streams.get(b"#Blob"), rows, sizes, offsets, s, b


def _assemblies(data):
    tables, strings, _, rows, sizes, offsets, s, b = metadata_tables(data)

    def entry(offset, skip):
        version = struct.unpack_from("<4H", tables, offset)
        start = struct.unpack_from("<I" if s == 4 else "<H", tables, offset + skip)[0]
        end = strings.index(b"\0", start, start + 512)
        name = strings[start:end].decode("utf8")
        if not name:
            raise ValueError("Empty assembly name")
        return name, ".".join(map(str, version))

    return entry(offsets[32]+4, 12+b), [
        entry(offsets[35]+i*sizes[35], 12+b) for i in range(rows[35])
    ]


def _read(path, pe):
    clr = pe.get("clr_metadata") or {}
    size = clr.get("metadata_size", 0)
    if not 20 <= size <= 16 * 1024 * 1024:
        raise ValueError("Missing or oversized CLR metadata")
    rva = int(clr["metadata_rva"], 16)
    offset = BinaryFormatInspector.rva_to_offset(pe, rva)
    if offset is None or BinaryFormatInspector.rva_to_offset(pe, rva+size-1) != offset+size-1:
        raise ValueError("Unmapped CLR metadata")
    with open_read(str(path)) as f:
        f.seek(offset)
        data = f.read(size)
    if len(data) != size:
        raise ValueError("Short metadata read")
    return _assemblies(data)


def _arch(pe):
    flags = int(pe["clr_metadata"]["flags"], 16)
    machine = pe.get("machine", "").split(" ")[0].lower()
    if machine in ("i386", "x86") and flags & 1 and not flags & 2:
        return "AnyCPU"
    return machine


def audit_managed(path, pe, directory):
    result = {"scope": "DIRECT_LOCAL_ASSEMBLYREF", "references": [],
              "limitation": "No runtime binding, GAC, redirects, version policy or transitive resolution."}
    try:
        _, refs = _read(path, pe)
        arch = _arch(pe)
        root = Path(directory or os.path.dirname(os.path.abspath(path))).resolve()
    except (OSError, ValueError, KeyError, struct.error, RuntimeError) as exc:
        return {**result, "status": "unavailable", "reason": str(exc)}
    result.update(status="partial", target_arch=arch)
    remaining = 64 * 1024 * 1024
    for name, version in refs:
        row = {"name": name, "version": version, "state": "unverified"}
        result["references"].append(row)
        if not re.fullmatch(r"[\w.-][\w. -]{0,199}", name) or name.endswith((".", " ")):
            continue
        candidate = root / (name + ".dll")
        if candidate.is_reserved():
            continue
        try:
            if candidate.resolve().parent != root or candidate.is_symlink():
                continue
            if not candidate.is_file():
                row["state"] = "not_found_locally"
                continue
            size = candidate.stat().st_size
            if size > remaining:
                row["state"] = "budget_exceeded"
                continue
            remaining -= size
            local = BinaryFormatInspector.inspect(str(candidate))
            (actual, found_version), _ = _read(candidate, local)
            other = _arch(local)
            row.update(path=str(candidate), candidate_arch=other, candidate_version=found_version)
            if actual.casefold() != name.casefold():
                row["state"] = "name_mismatch"
            elif "AnyCPU" not in (arch, other) and arch != other:
                row["state"] = "architecture_mismatch"
            elif found_version != version:
                row["state"] = "version_difference"
            else:
                row["state"] = "local_candidate"
        except (ValueError, OSError, KeyError, struct.error, RuntimeError):
            continue
    return result
