import ctypes as c
from ipaddress import ip_address
import socket
from types import SimpleNamespace
from unittest.mock import patch
from xml.etree import ElementTree as ET

import pytest

from windows_intelligence.system_introspection import network_evidence as net
from windows_intelligence.system_introspection import network_tables as tables
from windows_intelligence.evidence_engine.assessment import network_assessment


def test_table_layout():
    assert [c.sizeof(t) for t in (tables.Neighbor, tables.Route, tables.Interface)] == [88, 104, 1352]
    assert tables.Interface.received.offset == 1208
    assert tables.Interface.sent.offset == 1280


def test_udp_capacity_and_retries():
    raw = b"\1\0\0\0" + tables.UDP_ROWS[2].pack(b"\x7f\0\0\1", socket.htons(123), 42) + bytes(8)
    sizes = iter([4, len(raw), len(raw)])

    def query(buf, size, sort, family, kind, reserved):
        size._obj.value = next(sizes)
        if buf is None or len(buf) < len(raw):
            return 122
        buf.raw = raw
        return 0

    assert tables._udp_bytes(query, 2) == raw
    rows = list(tables._udp_rows(raw, 2, 42, None))
    assert len(rows) == 1 and rows[0]["local_address"] == "127.0.0.1:123"


@pytest.mark.parametrize("both", [False, True])
def test_udp_denied(both):
    api = SimpleNamespace(GetExtendedUdpTable=lambda: None)
    with patch.object(c, "WinDLL", create=True, return_value=api), patch.object(
            tables, "_udp_bytes", side_effect=[PermissionError(5, "x"), OSError() if both else bytes(4)]):
        result = tables.udp()
    assert result["status"] == ("unavailable" if both else "partial")
    assert result["total_endpoints"] == (None if both else 0)


def test_neighbor_identity_and_scope():
    def row(ip, index, state, mac):
        address = SimpleNamespace(ip=lambda: ip_address(ip))
        return SimpleNamespace(address=address, index=index, state=state, mac=mac, length=len(mac))
    addr = b"\x02\x11\x22\x33\x44\x55"
    rows = [row("192.0.2.1", 1, 5, addr), row("192.0.2.1", 2, 4, addr),
            row("ff02::1", 1, 6, addr), row("192.0.2.4", 1, 1, bytes(6))]
    with patch.object(tables, "_table", return_value=rows):
        result = tables.neighbors([dict(prefix="0.0.0.0/0", next_hop="192.0.2.1", interface_index=1)])
    assert [r["default_gateway"] for r in result["rows"]] == [True, False]
    assert result["reachable_rows"] == result["distinct_link_addresses"] == 1
    assert result["physical_device_count"] is None


def test_interface_reset_and_disappearance():
    with patch.object(tables, "_counters", side_effect=[
            {1: (5, 10, 20), 2: (6, 90, 30), 3: (7, 0, 0)}, {1: (5, 13, 29), 2: (6, 5, 33)}]), \
            patch.object(tables.time, "sleep"), patch.object(tables.time, "monotonic", side_effect=[1, 1.5]):
        result = tables.traffic(500)
    assert result["status"] == "partial" and result["disappeared_interfaces"] == [7]
    assert result["rows"][0]["receive_Bps"] == 6
    assert result["rows"][0]["send_Bps"] == 18
    assert "sent_bytes" not in result["rows"][1]


def test_dns_only_matching_cached_records():
    raw = (b"Record Name . : host.example\n A (Host) Record . : 192.0.2.5\n\n"
           b"Record Name : private.example\nAAAA Record . : ::1\n")
    result = net.dns_candidates(raw, [dict(state="ESTABLISHED", pid=5, remote_ip="192.0.2.5")])
    assert result["address_records"] == 2
    assert result["matches"][0]["candidate_names"] == ["host.example"]
    assert "private" not in str(result)
    assert net.dns_candidates(b"unsupported locale", [])["status"] == "no_evidence"


def event(source, number, second, activity=""):
    return ET.fromstring(f"""<Events><Event><System><EventID>{number}</EventID>
        <EventRecordID>{number}</EventRecordID><Correlation ActivityID="{activity}"/>
        <TimeCreated SystemTime="2026-12-01T00:00:{second:02d}Z"/></System>
        <EventData><Data>PRIVATE</Data></EventData></Event></Events>""")


@pytest.mark.parametrize("second, expected", [(10, 1), (11, 0)])
def test_time_proximity_and_activity_not_execution(second, expected):
    ident = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    rows = [dict(source="wifi", kind="connected", time_utc="2026-12-01T00:00:00Z")]
    for key, number in (("profile", 10000), ("winrm", 145), ("powershell", 4104)):
        rows.extend(net._metadata(key, event(key, number, second, ident))["timeline"])
    result = net._correlate(rows)
    assert result["wifi_profile_within_10s"] == expected
    assert result["powershell_winrm_activity_candidates"] == 1
    assert result["remote_command_executed"] is None
    assert "PRIVATE" not in str(rows) and ident.replace("-", "") not in str(rows)


def test_denied_history_never_implies_zero_or_success():
    with patch.object(net, "_events", side_effect=PermissionError("secret")), \
            patch.object(net, "_event_root", side_effect=PermissionError("secret")):
        result = net.history(30, False)
    assert result["status"] == "partial" and "timeline" not in result
    assert result["correlations"]["powershell_winrm_activity_candidates"] is None
    assert "secret" not in str(result)
    assessment = network_assessment({"history": result})
    assert "winrm_incomplete" in assessment["gaps"]
    assert "remote_command_execution_unverified" in assessment["gaps"]


@pytest.mark.parametrize("options", [dict(pid=True), dict(traffic_ms=99), dict(traffic_ms=5001),
                                     dict(local_port=0), dict(history_days=-1), dict(dns="false")])
def test_invalid_options(options):
    with pytest.raises(ValueError):
        net.audit(**options)


def test_default_no_extra_io():
    with patch("windows_intelligence.NetworkHardwareInspector.audit_tcp_connections",
               return_value={"status": "success"}), patch.object(net, "_collect") as collect:
        assert net.audit() == {"status": "success"}
        collect.assert_not_called()
