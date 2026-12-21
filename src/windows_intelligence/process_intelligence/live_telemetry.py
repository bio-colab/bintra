"""Bounded Windows samples. Keep raw process and endpoint identities in memory."""
from collections import Counter, defaultdict
import ctypes as c
from datetime import datetime, timezone
import os
import shutil
import struct
import time

from .process_counters import snapshot
from .task_manager import TaskManagerInspector, MEMORYSTATUSEX
from ..system_introspection import network_tables
from ..system_introspection.platform_evidence import _ioctl


def _disks():
    api = c.WinDLL("kernel32", use_last_error=True)
    names = c.create_unicode_buffer(65536)
    count = api.QueryDosDeviceW(None, names, len(names))
    if not count:
        raise c.WinError(c.get_last_error())
    disks = {}
    for name in names[:count].split("\0"):
        if name.startswith("PhysicalDrive") and name[13:].isdecimal():
            try:
                data = _ioctl(api, "\\\\.\\" + name, 0x70020)
                disks[name] = struct.unpack_from("<QQ", data) if len(data) >= 16 else None
            except OSError:
                disks[name] = None
    return disks


def _volumes():
    api = c.WinDLL("kernel32")
    volumes = []
    mask = api.GetLogicalDrives()
    for i in range(26):
        root = chr(65 + i) + ":\\"
        if mask & (1 << i) and api.GetDriveTypeW(root) == 3:
            try:
                usage = shutil.disk_usage(root)
                volumes.append(dict(volume=root, total_bytes=usage.total, free_bytes=usage.free))
            except OSError:
                volumes.append(dict(volume=root, free_bytes=None))
    return volumes


def _machine():
    api = TaskManagerInspector._get_k32()
    mem = MEMORYSTATUSEX()
    mem.dwLength = c.sizeof(mem)
    idle, kernel, user = c.c_uint64(), c.c_uint64(), c.c_uint64()
    if not api.GlobalMemoryStatusEx(c.byref(mem)) or not api.GetSystemTimes(
            c.byref(idle), c.byref(kernel), c.byref(user)):
        raise OSError("system_counters_unavailable")
    return dict(idle=idle.value, total=kernel.value + user.value, ram_pct=mem.dwMemoryLoad,
                available_bytes=mem.ullAvailPhys, used_bytes=mem.ullTotalPhys - mem.ullAvailPhys,
                commit_bytes=mem.ullTotalPageFile - mem.ullAvailPageFile)


def _endpoints():
    from ..system_introspection.network_evidence import audit
    data = audit(udp=True)
    rows = Counter()
    for row in data["connections"]:
        rows[(row["pid"], "tcp", row["local_address"], row["remote_address"], row["state"])] += 1
    for row in data["udp"].get("endpoints", []):
        rows[(row["pid"], "udp", row["local_address"], None, "BOUND")] += 1
    return rows, data["status"] == "success"


def _regions(pid):
    from ..runtime_telemetry.virtual_memory_inspector import VirtualMemoryInspector
    view = VirtualMemoryInspector.inspect_process(pid)
    if view.is_simulated or not view.regions:
        raise OSError("no_live_regions")
    return {r.base_address: (r.region_size, r.state, r.protect) for r in view.regions}


def _capture(pid, path):
    from .file_usage_inspector import FileUsageInspector
    issues = []

    def observe(key, fn, default=None):
        try:
            return fn()
        except (OSError, ValueError, AttributeError) as exc:
            issues.append(dict(source=key, error=type(exc).__name__, code=getattr(exc, "winerror", None)))
            return default

    machine = observe("system", _machine)
    ticks = time.monotonic()
    stamp = datetime.now(timezone.utc).isoformat()
    rows = observe("processes", snapshot, {})
    interfaces = observe("interfaces", network_tables._counters, {})
    disks = observe("disks", _disks, {})
    endpoints, complete = observe("endpoints", _endpoints, (Counter(), False))
    files = observe("file", lambda: set(FileUsageInspector._file_user_pids(path))) if path else None
    regions = observe("regions", lambda: _regions(pid)) if pid else None
    # Only join sequential observations when the PID survived the collection window.
    after = observe("identity_check", snapshot, {})
    stable = {k for k, r in rows.items() if k in after and r["created"] and r["created"] == after[k]["created"]}
    if not complete:
        issues.append(dict(source="endpoints", error="incomplete"))
    if not interfaces or not disks or None in disks.values():
        issues.append(dict(source="io", error="incomplete"))
    if pid and pid not in stable:
        regions = None
        issues.append(dict(source="regions", error="identity_unconfirmed"))
    return dict(utc=stamp, ticks=ticks, machine=machine, rows=rows, stable=stable, files=files,
                interfaces=interfaces, disks=disks, endpoints=endpoints, complete=complete,
                regions=regions, issues=issues)


def _identity(r):
    return f"{r['pid']}:{r['created']}"


def _change(before, after):
    return after - before if after >= before else None


def _disk_delta(a, b):
    result = []
    for key in sorted(a.keys() | b.keys()):
        old, new = a.get(key), b.get(key)
        read, write = (_change(old[0], new[0]), _change(old[1], new[1])) if old and new else (None, None)
        result.append(dict(disk=key, read_bytes=read, write_bytes=write))
    return result


def _endpoint_links(sample):
    counts = defaultdict(Counter)
    for (pid, kind, local, remote, state), n in sample["endpoints"].items():
        if pid in sample["stable"] and pid:
            counts[pid][state] += n
    return counts


def _linked_endpoints(sample):
    result = Counter()
    for (pid, kind, local, remote, state), count in sample["endpoints"].items():
        if pid > 4 and pid in sample["stable"]:
            result[_identity(sample["rows"][pid]), kind, local, remote, state] += count
    return result


def _endpoint_rows(counter, limit):
    return [dict(identity=identity, protocol=kind, local=local, remote=remote, state=state, count=count)
            for (identity, kind, local, remote, state), count in counter.most_common(limit)]


def _process_delta(a, b, elapsed):
    previous, current = a["rows"], b["rows"]
    links = _endpoint_links(b)
    result = []
    for pid, item in current.items():
        if pid <= 4:
            continue
        prior = previous.get(pid)
        parent = current.get(item["parent"])
        valid_parent = parent and parent["pid"] != pid and 0 < parent["created"] <= item["created"]
        cpu = memory = read = write = None
        if prior and item["created"] and item["created"] == prior["created"]:
            ticks = _change(prior["cpu"], item["cpu"])
            if ticks is not None:
                cpu = round(ticks / (elapsed * 100000 * (os.cpu_count() or 1)), 3)
            memory = item["rss"] - prior["rss"]
            read = _change(prior["read"], item["read"])
            write = _change(prior["write"], item["write"])
        joined = pid in b["stable"]
        result.append(dict(pid=pid, identity=_identity(item), name=item["name"], parent_pid=item["parent"],
                           parent_identity=_identity(parent) if valid_parent else None, cpu_pct=cpu,
                           working_set_bytes=item["rss"], working_set_delta=memory, commit_bytes=item["commit"],
                           io_read_bytes=read, io_write_bytes=write, threads=item["threads"], handles=item["handles"],
                           endpoint_states=dict(links[pid]) if joined and b["complete"] else None,
                           file_user=pid in b["files"] if joined and b["files"] is not None else None))
    return sorted(result, key=lambda r: (r["cpu_pct"] is not None, r["cpu_pct"], r["working_set_bytes"]), reverse=True)


def _groups(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["name"].casefold()].append(row)
    result = []
    for name, members in groups.items():
        measured = [r["cpu_pct"] for r in members if r["cpu_pct"] is not None]
        result.append(dict(image_name=name, pids=[r["pid"] for r in members],
                           working_set_sum=sum(r["working_set_bytes"] for r in members),
                           cpu_pct=round(sum(measured), 3) if len(measured) == len(members) else None))
    return sorted(result, key=lambda g: g["working_set_sum"], reverse=True)


def _interval(a, b, pid):
    seconds = b["ticks"] - a["ticks"]
    rows = _process_delta(a, b, seconds)
    old, new = a["machine"], b["machine"]
    system = {k: v for k, v in (new or {}).items() if k not in ("idle", "total")}
    system["cpu_pct"] = None
    if old and new:
        total, idle = new["total"] - old["total"], new["idle"] - old["idle"]
        if total > 0 and 0 <= idle <= total:
            system["cpu_pct"] = round(100 * (total - idle) / total, 2)
    interfaces = network_tables.interface_delta(a["interfaces"], b["interfaces"], seconds)
    disks = _disk_delta(a["disks"], b["disks"])
    result = dict(start_utc=a["utc"], end_utc=b["utc"], seconds=round(seconds, 4), system=system,
                  disks=disks, interfaces=interfaces, issues=b["issues"], started=None, exited=None,
                  top_cpu=[{k: r[k] for k in ("identity", "name", "cpu_pct", "working_set_delta")}
                           for r in rows[:5] if r["cpu_pct"] is not None])
    if a["rows"] and b["rows"]:
        first, last = [{_identity(r): r["name"] for r in s["rows"].values() if r["pid"] > 4 and r["created"]}
                       for s in (a, b)]
        result["started"] = {k: last[k] for k in sorted(last.keys() - first.keys())}
        result["exited"] = {k: first[k] for k in sorted(first.keys() - last.keys())}
    if a["complete"] and b["complete"]:
        result["endpoint_rows_added"] = sum((b["endpoints"] - a["endpoints"]).values())
        result["endpoint_rows_removed"] = sum((a["endpoints"] - b["endpoints"]).values())
        initial, final = _linked_endpoints(a), _linked_endpoints(b)
        result["linked_added"] = _endpoint_rows(final - initial, 50)
        result["linked_removed"] = _endpoint_rows(initial - final, 50)
        result["linked_changes_truncated"] = max(len(final - initial), len(initial - final)) > 50
    if pid:
        result["region_changes"] = None
        if a["regions"] and b["regions"] and a["rows"][pid]["created"] == b["rows"][pid]["created"]:
            x, y = a["regions"], b["regions"]
            result["region_changes"] = dict(identity=_identity(b["rows"][pid]), added=len(y.keys()-x.keys()),
                                            removed=len(x.keys()-y.keys()),
                                            changed=sum(x[k] != y[k] for k in x.keys() & y.keys()))
    if b["files"] is not None:
        result["file_users"] = [r["identity"] for r in rows if r["file_user"]]
    return result, rows


def _findings(timeline, volumes):
    signals = []
    for vol in volumes:
        if vol["free_bytes"] is not None and vol["total_bytes"] and vol["free_bytes"] / vol["total_bytes"] < .05:
            signals.append(dict(code="low_free_space", volume=vol["volume"], free_bytes=vol["free_bytes"],
                                threshold_pct=5))
    for key in ("cpu_pct", "ram_pct"):
        values = [entry["system"].get(key) for entry in timeline[-3:]]
        if len(values) == 3 and all(v is not None and v >= 90 for v in values):
            signals.append(dict(code="sustained_" + key, values=values, threshold_pct=90))
    return signals


def performance(samples=None, interval_ms=1000, pid=None, file_path=None):
    if samples is None and pid is None and file_path is None and interval_ms == 1000:
        return TaskManagerInspector.get_system_performance()
    if samples is None:
        samples = 2
    if type(samples) is not int or not 2 <= samples <= 20:
        raise ValueError("samples must be 2..20")
    if type(interval_ms) is not int or not 100 <= interval_ms <= 5000 or (samples-1)*interval_ms > 30000:
        raise ValueError("interval_ms must be 100..5000 and total requested delay at most 30 seconds")
    if pid is not None and (type(pid) is not int or not 4 < pid <= 0xffffffff):
        raise ValueError("region PID must be greater than 4")
    if os.name != "nt" or c.sizeof(c.c_void_p) != 8:
        return dict(status="not_applicable", reason="live_samples_require_64_bit_windows")
    if file_path is not None:
        if not isinstance(file_path, str) or not os.path.isabs(file_path) or not os.path.splitdrive(file_path)[0].endswith(":"):
            raise ValueError("file_path requires a local absolute file")
        if c.WinDLL("kernel32").GetDriveTypeW(os.path.splitdrive(file_path)[0] + "\\") != 3:
            raise ValueError("file_path requires a local fixed disk file")
        file_path = os.path.realpath(file_path)
        if c.WinDLL("kernel32").GetDriveTypeW(os.path.splitdrive(file_path)[0] + "\\") != 3 or not os.path.isfile(file_path):
            raise ValueError("file_path requires a local fixed disk file")
    previous = _capture(pid, file_path)
    initial_issues = previous["issues"]
    timeline = []
    for _ in range(samples-1):
        time.sleep(max(0, previous["ticks"] + interval_ms / 1000 - time.monotonic()))
        current = _capture(pid, file_path)
        entry, rows = _interval(previous, current, pid)
        timeline.append(entry)
        previous = current
    volumes = _volumes()
    linked = _linked_endpoints(current)
    incomplete = initial_issues or len(linked) > 1000 or not volumes or any(v["free_bytes"] is None for v in volumes) or any(
        t["issues"] or t.get("linked_changes_truncated") or t["system"]["cpu_pct"] is None or t["interfaces"]["status"] != "success"
        or any(None in d.values() for d in t["disks"]) or (pid and t["region_changes"] is None)
        for t in timeline)
    return dict(status="partial" if incomplete else "success", samples=samples, initial_issues=initial_issues,
                timeline=timeline, volumes=volumes, findings=_findings(timeline, volumes),
                processes=rows, image_groups=_groups(rows), detail_scope="last_interval",
                linked_endpoints=_endpoint_rows(linked, 1000), linked_endpoints_truncated=len(linked) > 1000,
                unlinked_endpoint_rows=sum(current["endpoints"].values()) - sum(linked.values()),
                endpoint_rows=sum(current["endpoints"].values()))
