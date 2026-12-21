"""Optional local Windows evidence. Keep native output and host identifiers out of history."""
from collections import Counter
from datetime import datetime
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET


def _run(exe, *args):
    binary = Path(os.environ["SystemRoot"]) / "System32" / exe
    return subprocess.run([str(binary), *args], stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=30, check=True,
                          creationflags=subprocess.CREATE_NO_WINDOW).stdout


def _collect(source, fn):
    try:
        return {"source": source, "status": "success", **fn()}
    except (OSError, subprocess.SubprocessError, ET.ParseError, ValueError, KeyError) as exc:
        return {"source": source, "status": "error", "error_code": type(exc).__name__,
                "native_code": getattr(exc, "returncode", getattr(exc, "winerror", None))}


def _udp(data, pid, port):
    rows = []
    invalid = 0
    for line in data.decode("ascii", errors="replace").splitlines():
        fields = line.split()
        if not fields or fields[0] != "UDP":
            continue
        try:
            _, endpoint, _, owner = fields
            host, number = endpoint.rsplit(":", 1)
            address = ipaddress.ip_address(host.strip("[]"))
            number, owner = int(number), int(owner)
            if not 0 <= number <= 65535 or owner < 0:
                raise ValueError
        except ValueError:
            invalid += 1
            continue
        if (pid is None or pid == owner) and (port is None or port == number):
            rows.append(dict(pid=owner, local_address=endpoint, local_ip=str(address),
                             local_port=number, family=f"IPv{address.version}"))
    return {"status": "partial" if invalid else "success", "invalid_rows": invalid,
            "total_endpoints": len(rows), "endpoints": rows}


def _attach(report, key, data):
    report[key] = data
    if data["status"] != "success" and report.get("status", "success") == "success":
        report["status"] = "partial"


def add_udp(report, pid=None, port=None):
    if os.name == "nt":
        _attach(report, "udp", _collect("netstat -ano", lambda: _udp(
            _run("netstat.exe", "-ano"), pid, port)))
    return report


def _battery(root):
    batteries = []
    for node in root.findall("./{*}Batteries/{*}Battery"):
        def value(tag):
            text = node.findtext("{*}" + tag)
            return int(text) if text and text.isdecimal() else None
        design, full = value("DesignCapacity"), value("FullChargeCapacity")
        health = round(100 * full / design, 1) if design and full else None
        batteries.append(dict(design_mwh=design, full_mwh=full, health_pct=health,
                              reported_cycles=value("CycleCount")))
    history = [{"date": x.get("LocalStartDate")[:10], "full_mwh": int(x.get("FullChargeCapacity"))}
               for x in root.findall("./{*}History/*")
               if x.get("LocalStartDate") and x.get("FullChargeCapacity", "").isdecimal()]
    status = "success" if batteries else "no_evidence"
    if any(b["health_pct"] is None for b in batteries):
        status = "partial"
    return dict(status=status, batteries=batteries, system_capacity_history=history)


def _powercfg():
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "battery.xml"
        _run("powercfg.exe", "/batteryreport", "/xml", "/output", str(path))
        return _battery(ET.parse(path).getroot())


CHANNELS = {
    "usb": ("Microsoft-Windows-Partition/Diagnostic", {1006: "storage_event"}),
    "wifi": ("Microsoft-Windows-WLAN-AutoConfig/Operational",
             {8001: "connected", 8002: "failed", 8003: "disconnected"}),
    "power": ("System", {12: "boot", 13: "shutdown", 41: "kernel_power_loss",
                         42: "sleep", 107: "resume", 6008: "unexpected_shutdown"}),
}
PROVIDERS = {12: "Microsoft-Windows-Kernel-General", 13: "Microsoft-Windows-Kernel-General",
             41: "Microsoft-Windows-Kernel-Power", 42: "Microsoft-Windows-Kernel-Power",
             107: "Microsoft-Windows-Kernel-Power", 6008: "EventLog"}
LIMIT = 5000


def _usbstor(index):
    import winreg
    containers, instances = {}, []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\USBSTOR") as root:
        models = winreg.QueryInfoKey(root)[0]
        for i in range(models):
            with winreg.OpenKey(root, winreg.EnumKey(root, i)) as model:
                for j in range(winreg.QueryInfoKey(model)[0]):
                    name = winreg.EnumKey(model, j)
                    ref = f"registry-{i+1}-{j+1}"
                    item = {"ref": ref, "model_ref": f"model-{i+1}"}
                    instances.append(item)
                    with winreg.OpenKey(model, name) as subkey:
                        try:
                            container = winreg.QueryValueEx(subkey, "ContainerID")[0]
                            if container:
                                item["container_ref"] = containers.setdefault(
                                    container.casefold(), f"container-{len(containers)+1}")
                        except FileNotFoundError:
                            pass
                    token = re.sub(r"&\d+$", "", name).casefold()
                    if token:
                        index.setdefault(token, []).append(ref)
    return dict(models=models, instances=len(instances), containers=len(containers), records=instances)


def _time(stamp):
    # Windows emits seven fractional digits. Python 3.10 accepts six.
    if not stamp.endswith("Z"):
        raise ValueError("expected UTC")
    base, _, fraction = stamp[:-1].partition(".")
    return datetime.fromisoformat(base).replace(microsecond=int((fraction + "000000")[:6]))


def _events(key, days, index):
    channel, kinds = CHANNELS[key]
    tests = [f"EventID={n}" if key != "power" else
             f"(Provider[@Name='{PROVIDERS[n]}'] and EventID={n})" for n in kinds]
    query = "*[System[(" + " or ".join(tests) + ")"
    if days:
        query += f" and TimeCreated[timediff(@SystemTime) <= {days * 86400000}]"
    raw = _run("wevtutil.exe", "qe", channel, "/q:" + query + "]]", "/rd:true",
               f"/c:{LIMIT + 1}", "/f:xml", "/e:Events", "/uni:true")
    xml = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", raw.decode("utf-16"))
    return _summarize(key, ET.fromstring(xml), index)


def _summarize(key, root, index=None):
    kinds = CHANNELS[key][1]
    rows, groups, serials, connected = [], {}, set(), set()
    invalid = 0
    wifi_fields = {k: Counter() for k in ("AuthenticationAlgorithm", "CipherAlgorithm", "PHYType")}
    for event in root[:LIMIT]:
        system = event.find("{*}System")
        if system is None:
            invalid += 1
            continue
        try:
            number = int(system.findtext("{*}EventID", ""))
            time = system.find("{*}TimeCreated")
            if time is None:
                raise ValueError
            stamp = time.attrib["SystemTime"]
            _time(stamp)
            kind = kinds[number]
        except (KeyError, ValueError):
            invalid += 1
            continue
        fields = {x.get("Name"): (x.text or "").strip()
                  for x in event.findall("./{*}EventData/{*}Data")}
        if key == "usb" and fields.get("BusType") != "7":
            if not fields.get("BusType"):
                invalid += 1
            continue
        row = dict(source=key, time_utc=stamp, event_id=number, kind=kind,
                   record_id=system.findtext("{*}EventRecordID"))
        rows.append(row)
        if key == "power":
            continue
        if key == "wifi" and number == 8001:
            for name, counts in wifi_fields.items():
                if fields.get(name):
                    counts[fields[name]] += 1
        ident = fields.get("ParentId" if key == "usb" else "SSID")
        if key == "usb" and fields.get("SerialNumber"):
            serials.add(fields["SerialNumber"])
        if not ident:
            continue
        group = groups.setdefault(ident, dict(ref=f"{key}-{len(groups)+1}", count=0,
                                               first=stamp, last=stamp))
        row["ref"] = group["ref"]
        group["count"] += 1
        group["first"] = min(stamp, group["first"])
        group["last"] = max(stamp, group["last"])
        if key == "wifi" and number == 8001:
            connected.add(ident)
        if key == "usb":
            group.setdefault("model", fields.get("Model"))
            serial = fields.get("SerialNumber", "").casefold()
            if index and serial in index:
                matches = group.setdefault("registry_serial_candidates", [])
                matches.extend(ref for ref in index[serial] if ref not in matches)
            capacity = fields.get("Capacity", "")
            if capacity.isdecimal() and int(capacity):
                group.setdefault("capacity_bytes", int(capacity))
    partial = len(root) > LIMIT or invalid
    result = dict(status="partial" if partial else "success", truncated=len(root) > LIMIT,
                  invalid_records=invalid, counts=dict(Counter(r["kind"] for r in rows)),
                  timeline=rows)
    if key == "usb":
        result.update(parent_groups=list(groups.values()), distinct_serials=len(serials),
                      physical_device_count=None)
    if key == "wifi":
        result.update(networks=list(groups.values()), connected_names=len(connected),
                      connection_attributes={k: dict(v) for k, v in wifi_fields.items()})
    return result


def _correlate(rows):
    """Pair distinct records once. Their timestamps indicate logging, not the outage time."""
    findings, pending = [], {}
    boot = None
    for row in rows:
        n = row["event_id"]
        if row["source"] == "power" and n in (12, 13):
            boot = row["record_id"] if n == 12 else None
        elif boot and row["source"] in ("wifi", "usb"):
            row["preceding_boot_record"] = boot
        if n not in (41, 6008):
            continue
        now = _time(row["time_utc"])
        other = 6008 if n == 41 else 41
        if other in pending and abs((now - pending[other][0]).total_seconds()) <= 120:
            findings.append(dict(kind="probable_unexpected_shutdown", source="power",
                                 record_ids=[pending.pop(other)[1], row["record_id"]]))
            pending.clear()
        else:
            pending[n] = (now, row["record_id"])
    return findings


def _history(days, include_timeline=False):
    index, timeline = {}, []
    registry = _collect("HKLM/SYSTEM/CurrentControlSet/Enum/USBSTOR", lambda: _usbstor(index))
    if registry["status"] != "success":
        index.clear()
    sources = {"registry": registry}
    for key, (channel, _) in CHANNELS.items():
        data = _collect(channel, lambda: _events(key, days, index))
        timeline.extend(data.pop("timeline", []))
        sources[key] = data
    timeline.sort(key=lambda r: _time(r["time_utc"]))
    findings = _correlate(timeline)
    boots = [r for r in timeline if r["kind"] == "boot"]
    result = dict(status="success" if all(x["status"] == "success" for x in sources.values())
                  else "partial", days=days, limit_per_channel=LIMIT, sources=sources,
                  event_count=len(timeline), findings=findings,
                  latest_observed_boot_utc=boots[-1]["time_utc"] if boots else None,
                  linked_to_boot=sum("preceding_boot_record" in r for r in timeline))
    if include_timeline:
        result["timeline"] = timeline
    return result


def enrich_hardware(report, *, storage=False, battery=False, history_days=None, timeline=False, assess_evidence=False):
    from .device_inspector import NativeDeviceInspector
    if os.name != "nt":
        return report
    if timeline and history_days is None:
        history_days = 30
    if history_days is not None and (type(history_days) is not int or not 0 <= history_days <= 3650):
        raise ValueError("history_days must be 0..3650")
    if storage:
        _attach(report, "storage_devices", NativeDeviceInspector.audit_storage_devices())
    if battery:
        _attach(report, "battery", _collect("powercfg /batteryreport /xml", _powercfg))
    if history_days is not None:
        _attach(report, "history", _history(history_days, timeline))
    if assess_evidence:
        from ..evidence_engine.assessment import hardware_assessment
        report["assessment"] = hardware_assessment(report)
    return report
