"""Local snapshots and retained Windows event metadata. Never start a capture."""
from bisect import bisect_left
from collections import Counter, defaultdict
from datetime import datetime, timezone
from ipaddress import ip_address
import os
import re
from uuid import UUID

from .native_evidence import _attach, _collect, _event_root, _events, _run, _time, add_udp, CHANNELS
from . import network_tables as tables

LIMIT = 1000
LOGS = {
    "profile": ("NetworkProfile/Operational", {10000: "connected", 10001: "disconnected"}),
    "firewall": ("Windows Firewall With Advanced Security/Firewall",
                 {2004: "rule_added", 2005: "rule_changed", 2006: "rule_deleted",
                  2097: "policy_event", 2099: "policy_event"}),
    "winrm": ("WinRM/Operational", {142: "operation_error", 145: "operation", 161: "auth_error",
                                    254: "management_event"}),
    "powershell": ("PowerShell/Operational", {4103: "module_event", 4104: "script_block_event"}),
    "sessions": ("TerminalServices-LocalSessionManager/Operational",
                 {21: "logon", 23: "logoff", 24: "disconnect", 25: "reconnect"}),
}


def _owners(report):
    from ..process_intelligence.process_inventory import ProcessInventory
    ids = {r["pid"] for r in report.get("connections", []) + report.get("udp", {}).get("endpoints", [])}
    processes = ProcessInventory.enumerate_processes(max_processes=16384)
    names = {r["process_id"]: r["executable_name"] for r in processes if r["process_id"]}
    return dict(status="success" if ids <= names.keys() else "partial",
                scope="snapshot_pid", rows=[dict(pid=k, executable=names.get(k)) for k in sorted(ids)])


def dns_candidates(data, connections):
    # ipconfig only displays cached records. Never trigger a reverse lookup.
    peers = defaultdict(set)
    for row in connections:
        if row["state"] != "LISTEN":
            peers[row["remote_ip"]].add(row["pid"])
    matches = defaultdict(set)
    name = None
    records = invalid = 0
    for line in data.decode("ascii", "replace").splitlines():
        if not line.strip():
            name = None
        label, _, value = line.partition(":")
        label = label.strip(" .")
        if label == "Record Name":
            name = value.strip().lower()
        elif label in ("A (Host) Record", "AAAA Record"):
            try:
                address = str(ip_address(value.strip()))
            except ValueError:
                invalid += 1
                continue
            if not name or not re.fullmatch(r"[a-z0-9._-]{1,254}", name):
                invalid += 1
                continue
            records += 1
            if address in peers:
                matches[address].add(name)
    return dict(status="partial" if invalid else "success" if records else "no_evidence",
                scope="cache_address_overlap", address_records=records, invalid_records=invalid,
                matches=[dict(remote_ip=k, pids=sorted(peers[k]), candidate_names=sorted(v))
                         for k, v in sorted(matches.items())])


def _metadata(source, root):
    kinds = LOGS[source][1]
    rows, invalid = [], 0
    for event in root[:LIMIT]:
        try:
            system = event.find("{*}System")
            if system is None:
                raise ValueError
            event_id = int(system.findtext("{*}EventID", ""))
            created = system.find("{*}TimeCreated")
            if created is None:
                raise ValueError
            stamp = created.attrib["SystemTime"]
            _time(stamp)
            row = dict(source=source, event_id=event_id, kind=kinds[event_id], time_utc=stamp,
                       record_id=system.findtext("{*}EventRecordID"))
            correlation = system.find("{*}Correlation")
            if correlation is not None:
                for field in ("ActivityID", "RelatedActivityID"):
                    if correlation.get(field):
                        ident = UUID(correlation.get(field))
                        if ident.int:
                            row["_" + field] = ident.hex
            if source == "sessions":
                addr = event.findtext("./{*}UserData/{*}EventXML/{*}Address", "")
                try:
                    ip = ip_address(addr)
                    row["peer_hint"] = "local_or_unknown" if ip.is_loopback or ip.is_unspecified else "ip_present"
                except ValueError:
                    row["peer_hint"] = "local_or_unknown"
            rows.append(row)
        except (ValueError, KeyError):
            invalid += 1
    return dict(status="partial" if invalid or len(root) > LIMIT else "success",
                truncated=len(root) > LIMIT, invalid_records=invalid,
                counts=dict(Counter(r["kind"] for r in rows)), timeline=rows)


def _correlate(rows):
    profile = defaultdict(list)
    activities = defaultdict(set)
    for row in rows:
        if row["source"] == "profile":
            profile[row["kind"]].append((_time(row["time_utc"]), row["record_id"] or ""))
        if row["source"] == "winrm":
            for field in ("_ActivityID", "_RelatedActivityID"):
                if row.get(field):
                    activities[row[field]].add(row["record_id"])
    overlaps = activity_links = 0
    for row in rows:
        if row["source"] == "wifi":
            candidates = profile[row["kind"]]
            instant = _time(row["time_utc"])
            i = bisect_left(candidates, (instant, ""))
            nearby = candidates[max(0, i-1):i+1]
            if nearby:
                def delta(item):
                    return abs((item[0] - instant).total_seconds())
                nearest = min(nearby, key=delta)
                if delta(nearest) <= 10:
                    row["nearby_profile_record"] = nearest[1]
                    overlaps += 1
        if row["source"] == "powershell":
            ids = activities.get(row.get("_ActivityID"), set()) | activities.get(row.get("_RelatedActivityID"), set())
            if ids:
                row["winrm_record_candidates"] = sorted(ids, key=str)[:8]
                activity_links += 1
        row.pop("_ActivityID", None)
        row.pop("_RelatedActivityID", None)
    return dict(wifi_profile_within_10s=overlaps, powershell_winrm_activity_candidates=activity_links,
                remote_command_executed=None)


def history(days, timeline):
    sources = {"wifi": _collect(CHANNELS["wifi"][0], lambda: _events("wifi", days, {}))}
    for key, (suffix, kinds) in LOGS.items():
        channel = "Microsoft-Windows-" + suffix
        sources[key] = _collect(channel, lambda: _metadata(key, _event_root(channel, kinds, days, limit=LIMIT)))
    rows = [r for src in sources.values() for r in src.pop("timeline", [])]
    rows.sort(key=lambda row: _time(row["time_utc"]))
    for src in sources.values():
        if src["status"] == "success" and not src.get("counts"):
            src["status"] = "no_evidence"
    complete = all(src["status"] == "success" for src in sources.values())
    correlations = _correlate(rows)
    for name, pair in (("wifi_profile_within_10s", ("wifi", "profile")),
                       ("powershell_winrm_activity_candidates", ("powershell", "winrm"))):
        if any(sources[k]["status"] in ("error", "unavailable") for k in pair):
            correlations[name] = None
    result = dict(status="success" if complete else "partial", days=days, scope="host",
                  sources=sources, event_count=len(rows), correlations=correlations)
    if timeline:
        result["timeline"] = rows
    return result


def audit(*, pid=None, local_port=None, udp=False, neighbors=False, traffic_ms=None,
          owners=False, dns=False, history_days=None, timeline=False, assess_evidence=False):
    from windows_intelligence import NetworkHardwareInspector
    for flag in (udp, neighbors, owners, dns, timeline, assess_evidence):
        if type(flag) is not bool:
            raise ValueError("network flags must be boolean")
    for key, value, lo, hi in (("local_port", local_port, 1, 65535), ("pid", pid, 0, 0xffffffff),
                               ("traffic_ms", traffic_ms, 100, 5000), ("history_days", history_days, 0, 3650)):
        if value is not None and (type(value) is not int or not lo <= value <= hi):
            raise ValueError(f"{key} must be an integer from {lo} to {hi}")
    report = NetworkHardwareInspector.audit_tcp_connections(pid=pid, local_port_filter=local_port)
    if os.name != "nt":
        return report
    if udp:
        add_udp(report, pid, local_port)
    if any((neighbors, owners, dns, traffic_ms, timeline, assess_evidence)) or history_days is not None:
        report["snapshot_utc"] = datetime.now(timezone.utc).isoformat()
    if owners:
        _attach(report, "owners", _collect("ProcessInventory", lambda: _owners(report)))
    if dns:
        _attach(report, "dns", _collect("ipconfig /displaydns", lambda: dns_candidates(
            _run("ipconfig.exe", "/displaydns"), report.get("connections", []))))
    if neighbors:
        routes = _collect("GetIpForwardTable2", tables.routes)
        _attach(report, "routes", routes)
        _attach(report, "neighbors", _collect("GetIpNetTable2", lambda: tables.neighbors(routes.get("rows", []))))
    if traffic_ms is not None:
        _attach(report, "traffic", _collect("GetIfTable2", lambda: tables.traffic(traffic_ms)))
    if timeline or history_days is not None:
        _attach(report, "history", history(30 if history_days is None else history_days, timeline))
    if assess_evidence:
        from ..evidence_engine.assessment import network_assessment
        report["assessment"] = network_assessment(report)
    return report
