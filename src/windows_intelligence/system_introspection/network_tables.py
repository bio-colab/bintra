"""Read-only IP Helper snapshots. No address resolution or network probes."""
import ctypes as c
from ipaddress import ip_address
import socket
import struct
import time

U8, U32, U64 = c.c_uint8, c.c_uint32, c.c_uint64
UDP_ROWS = {2: struct.Struct("<4sII"), 23: struct.Struct("<16sIII")}
STATES = ("unreachable", "incomplete", "probe", "delay", "stale", "reachable", "permanent")


def _udp_rows(data, family, pid, port):
    row = UDP_ROWS[family]
    # IP Helper can leave spare capacity after the last row.
    end = 4 + int.from_bytes(data[:4], "little") * row.size
    if end > len(data):
        raise ValueError("invalid_udp_table")
    for address, *scope, raw_port, owner in row.iter_unpack(data[4:end]):
        number = socket.ntohs(raw_port & 65535)
        if (pid is not None and pid != owner) or (port is not None and port != number):
            continue
        host = str(ip_address(address))
        if scope and scope[0]:
            host += "%" + str(scope[0])
        endpoint = f"[{host}]:{number}" if scope else f"{host}:{number}"
        yield dict(pid=owner, local_address=endpoint, local_ip=host, local_port=number,
                   family="IPv6" if scope else "IPv4")


def _udp_bytes(query, family):
    size = U32()
    buf = None
    for _ in range(4):
        code = query(buf, c.byref(size), False, family, 1, 0)
        if code == 0 and buf is not None and size.value <= len(buf):
            return buf.raw[:size.value]
        if code != 122 or not 4 <= size.value <= 32 * 1024 * 1024:
            raise OSError(code, "udp_query_failed")
        buf = c.create_string_buffer(size.value)
    raise ValueError("unstable_udp_table")


def udp(pid=None, port=None):
    query = c.WinDLL("iphlpapi").GetExtendedUdpTable
    query.argtypes = [c.c_void_p, c.POINTER(U32), c.c_int, U32, U32, U32]
    query.restype = U32
    rows, issues = [], {}
    for family in UDP_ROWS:
        try:
            rows.extend(_udp_rows(_udp_bytes(query, family), family, pid, port))
        except (OSError, ValueError) as exc:
            issues["IPv4" if family == 2 else "IPv6"] = getattr(exc, "errno", "invalid_table")
    return dict(status="unavailable" if len(issues) == 2 else "partial" if issues else "success",
                endpoints=rows, total_endpoints=len(rows) if len(issues) < 2 else None,
                issues=issues, invalid_rows=0)


class Address(c.Structure):
    _fields_ = [("family", c.c_uint16), ("port", c.c_uint16), ("data", U32 * 6)]

    def ip(self):
        if self.family not in (2, 23):
            raise ValueError("unexpected_address_family")
        return ip_address(bytes(self)[4:8] if self.family == 2 else bytes(self)[8:24])


class Neighbor(c.Structure):
    _fields_ = [("address", Address), ("index", U32), ("luid", U64), ("mac", U8 * 32),
                ("length", U32), ("state", U32), ("flags", U8), ("age", U32)]


class Route(c.Structure):
    _fields_ = [("luid", U64), ("index", U32), ("destination", Address), ("prefix", U8),
                ("gateway", Address), ("site_prefix", U8), ("valid", U32), ("preferred", U32),
                ("metric", U32), ("protocol", U32), ("flags", U8 * 4), ("age", U32), ("origin", U32)]


class Interface(c.Structure):
    _fields_ = [("luid", U64), ("index", U32), ("guid", U32 * 4), ("alias", c.c_uint16 * 257),
                ("description", c.c_uint16 * 257), ("length", U32), ("addresses", U8 * 64),
                ("mtu", U32), ("kind", U32), ("media_fields", U32 * 5), ("flags", U8),
                ("oper", U32), ("admin", U32), ("media_state", U32), ("network_guid", U32 * 4),
                ("connection_type", U32), ("tx_speed", U64), ("rx_speed", U64),
                ("received", U64), ("in_stats", U64 * 8), ("sent", U64), ("out_stats", U64 * 8)]


def _table(name, row):
    class Table(c.Structure):
        _fields_ = [("count", U32), ("first", row)]

    api = c.WinDLL("iphlpapi")
    fn = getattr(api, name)
    args = [] if row is Interface else [0]
    fn.argtypes = [c.c_uint16] * len(args) + [c.POINTER(c.c_void_p)]
    fn.restype = U32
    api.FreeMibTable.argtypes = [c.c_void_p]
    api.FreeMibTable.restype = None
    ptr = c.c_void_p()
    code = fn(*args, c.byref(ptr))
    if code or not ptr.value:
        raise OSError(code, name)
    try:
        count = U32.from_address(ptr.value).value
        if count * c.sizeof(row) > 32 * 1024 * 1024:
            raise ValueError("table_limit")
        return (row * count).from_buffer_copy(c.string_at(ptr.value + Table.first.offset, count * c.sizeof(row)))
    finally:
        api.FreeMibTable(ptr)


def routes():
    return {"rows": [dict(interface_index=r.index, prefix=f"{r.destination.ip()}/{r.prefix}",
                          next_hop=str(r.gateway.ip()), route_metric=r.metric)
                     for r in _table("GetIpForwardTable2", Route)]}


def neighbors(route_rows):
    gateways = {(r["interface_index"], r["next_hop"]) for r in route_rows if r["prefix"].endswith("/0")}
    rows = []
    for r in _table("GetIpNetTable2", Neighbor):
        ip = r.address.ip()
        if ip.is_multicast or ip.is_loopback or ip.is_unspecified or r.length > 32:
            continue
        mac = bytes(r.mac[:r.length])
        if not any(mac) or mac[0] & 1:
            continue
        state = STATES[r.state] if r.state < len(STATES) else "unknown"
        rows.append(dict(interface_index=r.index, ip=str(ip), link_address=mac.hex(":"),
                         state=state, default_gateway=(r.index, str(ip)) in gateways if route_rows else None))
    return dict(rows=rows, distinct_link_addresses=len({r["link_address"] for r in rows}),
                reachable_rows=sum(r["state"] == "reachable" for r in rows), physical_device_count=None)


def _counters():
    return {r.luid: (r.index, r.received, r.sent) for r in _table("GetIfTable2", Interface)
            if r.oper == 1 and r.kind != 24 and not (r.flags & 2)}


def traffic(milliseconds):
    first = _counters()
    start = time.monotonic()
    time.sleep(milliseconds / 1000)
    last = _counters()
    elapsed = time.monotonic() - start
    return interface_delta(first, last, elapsed)


def interface_delta(first, last, elapsed):
    rows = []
    for key, (index, rx, tx) in last.items():
        before = first.get(key)
        if not before or index != before[0] or rx < before[1] or tx < before[2]:
            rows.append(dict(interface_index=index, status="baseline_missing_or_reset"))
            continue
        rows.append(dict(interface_index=index, status="success", received_bytes=rx-before[1],
                         sent_bytes=tx-before[2], receive_Bps=round((rx-before[1])/elapsed, 2),
                         send_Bps=round((tx-before[2])/elapsed, 2)))
    complete = first.keys() == last.keys() and all(r["status"] == "success" for r in rows)
    return dict(scope="interface", seconds=elapsed, rows=rows,
                disappeared_interfaces=[first[k][0] for k in sorted(first.keys() - last.keys())],
                status="success" if rows and complete else "partial")
