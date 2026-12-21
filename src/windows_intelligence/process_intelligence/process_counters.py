"""Windows x64 SYSTEM_PROCESS_INFORMATION counters, with bounded in-buffer names."""
import ctypes as c
import struct


def parse_table(raw, base):
    rows = {}
    pos = 0
    # Fixed part before Threads[] on 64-bit Windows. ImageName.Buffer points
    # into this allocation. Never dereference a pointer supplied in the record.
    while True:
        if len(raw) - pos < 256:
            raise ValueError("short_process_record")
        step, threads = struct.unpack_from("<II", raw, pos)
        end = pos + step if step else len(raw)
        if end > len(raw) or end < pos + 256 or step % 8:
            raise ValueError("invalid_process_offset")
        created, user, kernel = struct.unpack_from("<QQQ", raw, pos + 32)
        size, maximum, pointer = struct.unpack_from("<HH4xQ", raw, pos + 56)
        pid, parent, handles, session = struct.unpack_from("<QQII", raw, pos + 80)
        rss, commit = struct.unpack_from("<Q32xQ", raw, pos + 144)
        read, write = struct.unpack_from("<QQ", raw, pos + 232)
        start = pointer - base
        if size and (size % 2 or size > maximum or start < pos + 256 or start + size > end):
            raise ValueError("invalid_process_name")
        if pid in rows or pid > 0xffffffff:
            raise ValueError("invalid_process_id")
        name = raw[start:start + size].decode("utf-16le", "replace") if size else ""
        rows[pid] = dict(pid=pid, parent=parent, name=name, created=created, cpu=user + kernel,
                         rss=rss, commit=commit, handles=handles, session=session, threads=threads,
                         read=read, write=write)
        if not step:
            return rows
        pos = end


def snapshot():
    if c.sizeof(c.c_void_p) != 8:
        raise OSError("unsupported_process_table_layout")
    query = c.WinDLL("ntdll").NtQuerySystemInformation
    query.argtypes = [c.c_uint32, c.c_void_p, c.c_uint32, c.POINTER(c.c_uint32)]
    query.restype = c.c_int32
    size = 1024 * 1024
    used = c.c_uint32()
    for _ in range(6):
        if size > 64 * 1024 * 1024:
            break
        buf = c.create_string_buffer(size)
        status = query(5, buf, size, c.byref(used)) & 0xffffffff
        if status == 0xc0000004:
            size = max(size * 2, used.value + 65536)
            continue
        if status or not 256 <= used.value <= size:
            raise OSError(status, "process_table_failed")
        return parse_table(buf.raw[:used.value], c.addressof(buf))
    raise OSError("unstable_process_table")


def fill_missing(rows):
    missing = [r for r in rows if r["process_id"] > 4 and r["telemetry_status"] != "success"]
    if not missing:
        return
    try:
        counters = snapshot()
    except (AttributeError, OSError, ValueError):
        return
    for row in missing:
        item = counters.get(row["process_id"])
        if not item or not item["name"] or item["name"].casefold() != row.get("executable_name", "").casefold():
            continue
        if item["parent"] != row.get("parent_process_id") or not item["created"]:
            continue
        row.update(working_set_mb=round(item["rss"] / 2**20, 2), commit_mb=round(item["commit"] / 2**20, 2),
                   session_id=item["session"], handle_count=item["handles"], telemetry_status="success",
                   telemetry_source="SystemProcessInformation", creation_ticks=str(item["created"]))
