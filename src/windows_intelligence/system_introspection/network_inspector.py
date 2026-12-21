# -*- coding: utf-8 -*-
"""
Bintra Network Hardware Intelligence & Deep Driver Reverse Engineering Engine.
Provides authoritative read-only inspection of network adapters, NDIS miniports,
physical MAC layer, link characteristics, and performs end-to-end correlation:
PCIe Hardware -> SetupAPI DevNode -> SCM Driver Service -> Driver PE32+ Binary -> Live Ring-0 Memory (KASLR).
"""

import os
import sys
import ntpath
import socket
import struct
import ctypes
from ctypes import wintypes
from typing import Dict, Any, Optional

try:
    import winreg
except ImportError:
    winreg = None


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("lpSockaddr", ctypes.c_void_p),
        ("iSockaddrLength", ctypes.c_int),
    ]


class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass


IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("Flags", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", SOCKET_ADDRESS),
    ("PrefixOrigin", ctypes.c_int),
    ("SuffixOrigin", ctypes.c_int),
    ("DadState", ctypes.c_int),
    ("ValidLifetime", wintypes.ULONG),
    ("PreferredLifetime", wintypes.ULONG),
    ("LeaseLifetime", wintypes.ULONG),
    ("OnLinkPrefixLength", ctypes.c_uint8),
]


class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", wintypes.ULONG),
    ("IfIndex", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", wintypes.LPWSTR),
    ("Description", wintypes.LPWSTR),
    ("FriendlyName", wintypes.LPWSTR),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", wintypes.DWORD),
    ("Flags", wintypes.DWORD),
    ("Mtu", wintypes.DWORD),
    ("IfType", wintypes.DWORD),
    ("OperStatus", ctypes.c_int),
    ("Ipv6IfIndex", wintypes.DWORD),
    ("ZoneIndices", wintypes.DWORD * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_uint64),
    ("ReceiveLinkSpeed", ctypes.c_uint64),
]


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16),
        ("dwLocalScopeId", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwState", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


class NetworkHardwareInspector:
    """
    Authoritative read-only hardware intelligence engine for Windows network adapters
    and NDIS kernel driver reverse engineering.
    """

    SOCKET_ADDRESS = SOCKET_ADDRESS
    IP_ADAPTER_UNICAST_ADDRESS = IP_ADAPTER_UNICAST_ADDRESS
    IP_ADAPTER_ADDRESSES = IP_ADAPTER_ADDRESSES
    MIB_TCPROW_OWNER_PID = MIB_TCPROW_OWNER_PID
    MIB_TCP6ROW_OWNER_PID = MIB_TCP6ROW_OWNER_PID

    TCP_STATE_NAMES = {
        1: "CLOSED",
        2: "LISTEN",
        3: "SYN_SENT",
        4: "SYN_RCVD",
        5: "ESTABLISHED",
        6: "FIN_WAIT1",
        7: "FIN_WAIT2",
        8: "CLOSE_WAIT",
        9: "CLOSING",
        10: "LAST_ACK",
        11: "TIME_WAIT",
        12: "DELETE_TCB",
    }

    IF_TYPE_NAMES = {
        1: "OTHER",
        6: "ETHERNET_CSMACD",
        9: "TOKEN_RING",
        23: "PPP",
        24: "SOFTWARE_LOOPBACK",
        71: "IEEE80211_WIRELESS",
        131: "TUNNEL",
        243: "WWAN_PP",
        244: "WWAN_PP2",
    }

    OPER_STATUS_NAMES = {
        1: "UP (Connected / Operational)",
        2: "DOWN (Disconnected / Media Disconnected)",
        3: "TESTING",
        4: "UNKNOWN",
        5: "DORMANT",
        6: "NOT_PRESENT",
        7: "LOWER_LAYER_DOWN",
    }

    @classmethod
    def _load_iphlpapi(cls):
        """
        Authoritative loader and Win32 API signature typings for iphlpapi.dll.
        Returns the typed DLL instance or None on non-Windows/unsupported platforms.
        """
        windll_cls = getattr(ctypes, "WinDLL", None)
        if not windll_cls:
            return None
        iphlpapi = windll_cls("iphlpapi", use_last_error=True)
        # Authoritative Win32 API signature for GetAdaptersAddresses
        iphlpapi.GetAdaptersAddresses.restype = wintypes.ULONG
        iphlpapi.GetAdaptersAddresses.argtypes = [
            wintypes.ULONG,
            wintypes.ULONG,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.ULONG),
        ]
        # Authoritative Win32 API signature for GetExtendedTcpTable
        if hasattr(iphlpapi, "GetExtendedTcpTable"):
            iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD
            iphlpapi.GetExtendedTcpTable.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.DWORD),
                wintypes.BOOL,
                wintypes.ULONG,
                ctypes.c_int,
                wintypes.ULONG,
            ]
        return iphlpapi

    @classmethod
    def audit_network_adapters(cls, include_virtual: bool = True) -> Dict[str, Any]:
        """
        Enumerates live network adapters using Win32 iphlpapi.GetAdaptersAddresses.
        Extracts interface GUID, friendly name, physical MAC address, operational status,
        link speed, MTU, IPv4 and IPv6 addresses.
        """
        if os.name != "nt":
            return {
                "status": "not_applicable",
                "platform": sys.platform,
                "message": "Network adapter inspection requires a Windows NT host.",
                "total_adapters": 0,
                "adapters": []
            }

        try:
            iphlpapi = cls._load_iphlpapi()
            if not iphlpapi:
                return {
                    "status": "error",
                    "message": "WinDLL/iphlpapi is not available on this platform.",
                    "total_adapters": 0,
                    "adapters": []
                }
        except Exception as e:
            return {
                "status": "error",
                "message": f"Failed to initialize iphlpapi.dll Win32 API: {e}",
                "total_adapters": 0,
                "adapters": []
            }

        AF_UNSPEC = 0
        GAA_FLAG_INCLUDE_PREFIX = 0x0010
        size = wintypes.ULONG(16384)
        buf = ctypes.create_string_buffer(size.value)

        ret = iphlpapi.GetAdaptersAddresses(
            AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, None, ctypes.byref(buf), ctypes.byref(size)
        )
        if ret == 111:  # ERROR_BUFFER_OVERFLOW
            buf = ctypes.create_string_buffer(size.value)
            ret = iphlpapi.GetAdaptersAddresses(
                AF_UNSPEC, GAA_FLAG_INCLUDE_PREFIX, None, ctypes.byref(buf), ctypes.byref(size)
            )

        if ret != 0:
            return {
                "status": "error",
                "win32_code": ret,
                "message": f"GetAdaptersAddresses failed with error {ret}",
                "total_adapters": 0,
                "adapters": []
            }

        adapters = []
        curr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
        while curr:
            addr = curr.contents

            # 1. Length validation (Microsoft SDK versioning specification)
            min_base_size = IP_ADAPTER_ADDRESSES.FirstPrefix.offset + ctypes.sizeof(ctypes.c_void_p)
            if addr.Length < min_base_size:
                curr = curr.contents.Next
                continue

            name_guid = addr.AdapterName.decode("ascii", errors="ignore") if addr.AdapterName else ""
            friendly = addr.FriendlyName or ""
            desc = addr.Description or ""
            mac_len = min(addr.PhysicalAddressLength, 8)
            mac = "-".join(f"{b:02X}" for b in addr.PhysicalAddress[:mac_len]) if mac_len > 0 else ""

            # Check if Length covers Vista+ speed fields
            min_vista_size = IP_ADAPTER_ADDRESSES.ReceiveLinkSpeed.offset + ctypes.sizeof(ctypes.c_uint64)
            if addr.Length >= min_vista_size:
                rx_speed = addr.ReceiveLinkSpeed
                tx_speed = addr.TransmitLinkSpeed
                # When unplugged, Windows returns ~18.4 TB/s (0xFFFFFFFFFFFFFFFF // 1M)
                rx_mbps = round(rx_speed / 1_000_000, 1) if rx_speed < 10_000_000_000_000 else 0.0
                tx_mbps = round(tx_speed / 1_000_000, 1) if tx_speed < 10_000_000_000_000 else 0.0
            else:
                rx_mbps = 0.0
                tx_mbps = 0.0

            # 2. Collect Unicast IP Addresses with Length validation
            ipv4_list = []
            ipv6_list = []
            u_curr = addr.FirstUnicastAddress
            while u_curr:
                u_addr = u_curr.contents
                min_u_size = IP_ADAPTER_UNICAST_ADDRESS.Address.offset + ctypes.sizeof(SOCKET_ADDRESS)
                if u_addr.Length >= min_u_size:
                    sa_ptr = u_addr.Address.lpSockaddr
                    sa_len = u_addr.Address.iSockaddrLength
                    if sa_ptr and sa_len >= 16:
                        sa_family = ctypes.cast(sa_ptr, ctypes.POINTER(ctypes.c_uint16)).contents.value
                        if sa_family == 2:  # AF_INET
                            ip_raw = ctypes.string_at(sa_ptr + 4, 4)
                            ipv4_list.append(socket.inet_ntoa(ip_raw))
                        elif sa_family == 23 and sa_len >= 28:  # AF_INET6
                            ip6_raw = ctypes.string_at(sa_ptr + 8, 16)
                            ipv6_list.append(socket.inet_ntop(socket.AF_INET6, ip6_raw))
                u_curr = u_curr.contents.Next

            if_type_name = cls.IF_TYPE_NAMES.get(addr.IfType, f"IF_TYPE_{addr.IfType}")
            oper_name = cls.OPER_STATUS_NAMES.get(addr.OperStatus, f"OPER_{addr.OperStatus}")
            is_wireless = (addr.IfType == 71)

            # 3. Robust classification of virtual vs physical network adapters
            is_virtual_type = (addr.IfType in (23, 24, 131))  # PPP, Software Loopback, Tunnel
            desc_lower = desc.lower()
            friendly_lower = friendly.lower()
            virtual_keywords = ("virtual", "loopback", "wan miniport", "hyper-v", "vmware", "virtualbox", "tap-windows", "teredo", "wsl", "vpn", "tailscale", "wintun")
            is_virtual_name = any(kw in desc_lower or kw in friendly_lower for kw in virtual_keywords)
            is_virtual = is_virtual_type or is_virtual_name

            if not include_virtual and is_virtual:
                curr = curr.contents.Next
                continue

            adapters.append({
                "interface_guid": name_guid,
                "friendly_name": friendly,
                "description": desc,
                "physical_mac_address": mac,
                "interface_index": addr.IfIndex,
                "interface_type": if_type_name,
                "interface_type_code": addr.IfType,
                "is_wireless": is_wireless,
                "is_virtual": is_virtual,
                "operational_status": oper_name,
                "operational_status_code": addr.OperStatus,
                "is_connected": (addr.OperStatus == 1),
                "receive_link_speed_mbps": rx_mbps,
                "transmit_link_speed_mbps": tx_mbps,
                "mtu_bytes": addr.Mtu,
                "ipv4_addresses": ipv4_list,
                "ipv6_addresses": ipv6_list,
            })
            curr = curr.contents.Next

        return {
            "status": "success",
            "total_adapters": len(adapters),
            "adapters": adapters,
            "epistemic_classification": "WIN32_IPHLPAPI_ADAPTERS_ADDRESSES"
        }

    @classmethod
    def audit_tcp_connections(cls, pid: Optional[int] = None, local_port_filter: Optional[int] = None) -> Dict[str, Any]:
        """
        Authoritative read-only inspection of active TCP connections via Win32 iphlpapi.GetExtendedTcpTable.
        Extracts local/remote endpoints, port numbers, connection state, and owning process PID.
        Optionally filters by owning process PID.
        """
        if os.name != "nt":
            return {
                "status": "not_applicable",
                "platform": sys.platform,
                "message": "TCP connections inspection requires a Windows NT host.",
                "total_connections": 0,
                "connections": []
            }

        try:
            iphlpapi = cls._load_iphlpapi()
            if not iphlpapi or not hasattr(iphlpapi, "GetExtendedTcpTable"):
                return {
                    "status": "error",
                    "message": "iphlpapi.GetExtendedTcpTable is not available on this platform.",
                    "total_connections": 0,
                    "connections": []
                }
        except Exception as e:
            return {
                "status": "error",
                "message": f"Failed to initialize iphlpapi Win32 API: {e}",
                "total_connections": 0,
                "connections": []
            }

        connections = []
        issues = []
        ipv4_count = 0
        ipv6_count = 0
        AF_INET = 2
        AF_INET6 = 23
        TCP_TABLE_OWNER_PID_ALL = 5

        # 1. Query IPv4 TCP Table
        try:
            size_v4 = wintypes.DWORD(0)
            size_ptr_v4 = ctypes.pointer(size_v4)
            iphlpapi.GetExtendedTcpTable(None, size_ptr_v4, True, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
            if not size_v4.value:
                issues.append("ipv4_size")
            else:
                buf_v4 = (ctypes.c_ubyte * size_v4.value)()
                ret_v4 = iphlpapi.GetExtendedTcpTable(buf_v4, size_ptr_v4, True, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
                if ret_v4 or size_v4.value < 4:
                    issues.append("ipv4_query")
                else:
                    raw_bytes_v4 = bytes(buf_v4)
                    if len(raw_bytes_v4) >= 4:
                        num_entries_v4 = struct.unpack('<I', raw_bytes_v4[:4])[0]
                        row_size_v4 = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
                        for i in range(num_entries_v4):
                            offset = 4 + i * row_size_v4
                            if offset + row_size_v4 > len(raw_bytes_v4):
                                issues.append("ipv4_truncated")
                                break
                            row = MIB_TCPROW_OWNER_PID.from_buffer_copy(raw_bytes_v4[offset:offset+row_size_v4])
                            if pid is not None and row.dwOwningPid != pid:
                                continue

                            local_ip = socket.inet_ntoa(struct.pack('<I', row.dwLocalAddr))
                            remote_ip = socket.inet_ntoa(struct.pack('<I', row.dwRemoteAddr))
                            local_port = socket.ntohs(row.dwLocalPort & 0xffff)
                            if local_port_filter is not None and local_port != local_port_filter:
                                continue
                            remote_port = socket.ntohs(row.dwRemotePort & 0xffff)
                            state_code = int(row.dwState)
                            state_str = cls.TCP_STATE_NAMES.get(state_code, f"UNKNOWN_{state_code}")

                            connections.append({
                                "family": "IPv4",
                                "pid": int(row.dwOwningPid),
                                "local_address": f"{local_ip}:{local_port}",
                                "local_ip": local_ip,
                                "local_port": local_port,
                                "remote_address": f"{remote_ip}:{remote_port}",
                                "remote_ip": remote_ip,
                                "remote_port": remote_port,
                                "state": state_str,
                                "state_code": state_code
                            })
                            ipv4_count += 1
        except Exception:
            issues.append("ipv4_decode")

        # 2. Query IPv6 TCP Table
        try:
            size_v6 = wintypes.DWORD(0)
            size_ptr_v6 = ctypes.pointer(size_v6)
            iphlpapi.GetExtendedTcpTable(None, size_ptr_v6, True, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
            if not size_v6.value:
                issues.append("ipv6_size")
            else:
                buf_v6 = (ctypes.c_ubyte * size_v6.value)()
                ret_v6 = iphlpapi.GetExtendedTcpTable(buf_v6, size_ptr_v6, True, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0)
                if ret_v6 or size_v6.value < 4:
                    issues.append("ipv6_query")
                else:
                    raw_bytes_v6 = bytes(buf_v6)
                    if len(raw_bytes_v6) >= 4:
                        num_entries_v6 = struct.unpack('<I', raw_bytes_v6[:4])[0]
                        row_size_v6 = ctypes.sizeof(MIB_TCP6ROW_OWNER_PID)
                        for i in range(num_entries_v6):
                            offset = 4 + i * row_size_v6
                            if offset + row_size_v6 > len(raw_bytes_v6):
                                issues.append("ipv6_truncated")
                                break
                            row6 = MIB_TCP6ROW_OWNER_PID.from_buffer_copy(raw_bytes_v6[offset:offset+row_size_v6])
                            if pid is not None and row6.dwOwningPid != pid:
                                continue

                            try:
                                local_ip6 = socket.inet_ntop(socket.AF_INET6, bytes(row6.ucLocalAddr))
                            except Exception:
                                local_ip6 = "::"
                            try:
                                remote_ip6 = socket.inet_ntop(socket.AF_INET6, bytes(row6.ucRemoteAddr))
                            except Exception:
                                remote_ip6 = "::"
                            local_port6 = socket.ntohs(row6.dwLocalPort & 0xffff)
                            if local_port_filter is not None and local_port6 != local_port_filter:
                                continue
                            remote_port6 = socket.ntohs(row6.dwRemotePort & 0xffff)
                            state_code6 = int(row6.dwState)
                            state_str6 = cls.TCP_STATE_NAMES.get(state_code6, f"UNKNOWN_{state_code6}")

                            connections.append({
                                "family": "IPv6",
                                "pid": int(row6.dwOwningPid),
                                "local_address": f"[{local_ip6}]:{local_port6}",
                                "local_ip": local_ip6,
                                "local_port": local_port6,
                                "remote_address": f"[{remote_ip6}]:{remote_port6}",
                                "remote_ip": remote_ip6,
                                "remote_port": remote_port6,
                                "state": state_str6,
                                "state_code": state_code6
                            })
                            ipv6_count += 1
        except Exception:
            issues.append("ipv6_decode")

        return {
            "status": "partial" if issues else "success",
            "issues": issues,
            "filter_pid": pid,
            "filter_local_port": local_port_filter,
            "total_connections": len(connections),
            "ipv4_count": ipv4_count,
            "ipv6_count": ipv6_count,
            "connections": connections,
            "epistemic_classification": "WIN32_IPHLPAPI_EXTENDED_TCP_TABLE"
        }

    @classmethod
    def deep_dissect_network_device(cls, target_query: str = "wifi") -> Dict[str, Any]:
        """
        Conducts multi-layer hardware-to-ring0 reverse engineering for a specific network device:
        Layer 1: SetupAPI & CfgMgr32 PCIe Bus Topology
        Layer 2: NDIS & IP Stack Telemetry (MAC, Link Speed, Status)
        Layer 3: PnP Driver Registry & INF Metadata
        Layer 4: SCM Driver Service State
        Layer 5: Kernel Driver Binary Dissection (PE32+, Sections, Imports, PDB RSDS)
        Layer 6: Ring-0 Kernel Runtime Memory & KASLR Slide Calculation
        """
        from windows_intelligence.system_introspection.device_inspector import NativeDeviceInspector
        from windows_intelligence.system_introspection.driver_inspector import KernelDriverInspector
        from windows_intelligence.system_introspection.service_inspector import ServiceManagerInspector
        from binary_neural_engine import BinaryFormatInspector
        from pe_deep_forensics import PeDeepForensicsInspector

        # 1. Enumerate PnP Net Devices and NDIS adapters upfront for holistic correlation
        pnp_devs = NativeDeviceInspector.enumerate_devices(class_filter="Net")
        all_net = cls.audit_network_adapters(include_virtual=True)
        ndis_adapters = all_net.get("adapters", [])

        # Build query keyword set with standard networking synonyms
        q_norm = (target_query or "").strip().lower()
        query_keywords = {q_norm}
        if q_norm in ("wifi", "wi-fi", "wireless", "wlan", "802.11", "wlan0"):
            query_keywords.update(["wifi", "wi-fi", "wireless", "wlan", "802.11"])
        elif q_norm in ("eth", "ethernet", "lan", "gigabit", "eth0"):
            query_keywords.update(["ethernet", "lan", "gigabit", "i219", "realtek", "broadcom"])

        # Candidate scoring across PnP devices
        scored_candidates = []
        for d in pnp_devs:
            name = str(d.get("name") or "").lower()
            inst_id = str(d.get("device_instance_id") or "").lower()
            svc = str(d.get("service") or "").lower()
            score = 0

            # Match against PnP attributes
            for kw in query_keywords:
                if kw in name:
                    score += 25
                if kw in inst_id:
                    score += 25
                if kw in svc:
                    score += 25

            # Physical bus preference (PCI / USB vs virtual SWD / ROOT)
            is_pci = "pci\\" in inst_id
            is_usb = "usb\\" in inst_id
            if is_pci:
                score += 30
            elif is_usb:
                score += 20

            # Non-virtual preference
            is_virt = ("virtual" in name or "vwifi" in inst_id or "root\\" in inst_id or "kdnic" in inst_id)
            if not is_virt:
                score += 15

            # Check correlated NDIS adapter friendly name / description
            for a in ndis_adapters:
                a_desc = str(a.get("description") or "").lower()
                a_name = str(a.get("friendly_name") or "").lower()
                if (name and name in a_desc) or (a_desc and a_desc in name):
                    for kw in query_keywords:
                        if kw in a_name:
                            score += 25
                    if a.get("is_connected"):
                        score += 10
                    break

            if score > 0:
                scored_candidates.append((score, d))

        # Select highest scored device, or fallback to first physical PCIe net adapter
        target_pnp = None
        selection_method = "UNKNOWN"
        match_confidence = 0.0

        for d in pnp_devs:
            inst_id = str(d.get("device_instance_id") or "").lower()
            hw_id = str(d.get("hardware_id") or "").lower()
            svc = str(d.get("service") or "").lower()
            if q_norm and (q_norm == inst_id or q_norm == hw_id or (svc and q_norm == svc)):
                target_pnp = d
                selection_method = "EXACT_IDENTIFIER_MATCH"
                match_confidence = 1.0
                break

        if not target_pnp and scored_candidates:
            scored_candidates.sort(key=lambda x: x[0], reverse=True)
            top_score, target_pnp = scored_candidates[0]
            selection_method = "HEURISTIC_WEIGHTED_CANDIDATE_MATCH"
            match_confidence = min(round(top_score / 100.0, 2), 0.99)
        elif not target_pnp:
            for d in pnp_devs:
                if "PCI\\" in str(d.get("device_instance_id", "")).upper():
                    target_pnp = d
                    selection_method = "FALLBACK_FIRST_PHYSICAL_PCIE"
                    match_confidence = 0.50
                    break

        if not target_pnp:
            return {
                "status": "error",
                "dossier_completeness": "TARGET_NOT_FOUND",
                "message": f"No network device matching query '{target_query}' found."
            }

        # 2. Match with IPHelper Adapter
        adapter_guid = None
        driver_reg_info = {}
        # Pre-seed driver registry info from target_pnp if supplied
        for k_src, k_dst in [
            ("driver_version", "DriverVersion"),
            ("driver_desc", "DriverDesc"),
            ("driver_date", "DriverDate"),
            ("provider_name", "ProviderName"),
            ("net_cfg_instance_id", "NetCfgInstanceId"),
            ("inf_path", "InfPath"),
            ("characteristics", "Characteristics"),
            ("bus_type", "BusType"),
        ]:
            if target_pnp.get(k_src):
                driver_reg_info[k_dst] = target_pnp.get(k_src)

        driver_key = target_pnp.get("driver_key") or target_pnp.get("driver")
        if driver_key and winreg:
            reg_full = rf"SYSTEM\CurrentControlSet\Control\Class\{driver_key}"
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_full, 0, winreg.KEY_READ) as k:
                    sub_c, val_c, _ = winreg.QueryInfoKey(k)
                    for i in range(val_c):
                        try:
                            vname, vdata, _ = winreg.EnumValue(k, i)
                            if isinstance(vdata, (bytes, bytearray)):
                                vdata = vdata.hex()
                            driver_reg_info[vname] = vdata
                        except OSError:
                            break
            except Exception:
                pass
        adapter_guid = driver_reg_info.get("NetCfgInstanceId")

        # Query live IP adapters (already cached in all_net)
        matched_ip_adapter = None
        for a in all_net.get("adapters", []):
            if adapter_guid and a.get("interface_guid", "").lower() == adapter_guid.lower():
                matched_ip_adapter = a
                break
            elif target_pnp.get("name") and a.get("description") and target_pnp.get("name") in a.get("description"):
                matched_ip_adapter = a
                break

        # 3. Query SCM Service State
        svc_name = target_pnp.get("service") or ""
        scm_config = ServiceManagerInspector.get_service_config(svc_name) if svc_name else None
        
        # Check running state in SCM
        running_services = ServiceManagerInspector.enumerate_services(include_drivers=True, max_services=2048)
        svc_state = None
        for s in running_services:
            if s.get("service_name", "").lower() == svc_name.lower():
                svc_state = s
                break

        # 4. Resolve Candidate Driver File Names and Locate Binary
        target_driver_names = set()
        if svc_name:
            target_driver_names.add(svc_name.lower())
            target_driver_names.add(f"{svc_name.lower()}.sys")

        driver_file_path = None
        if scm_config and scm_config.get("binary_path"):
            bpath = str(scm_config["binary_path"]).strip()
            # Extract raw sys filename (ntpath for cross-platform Linux CI safety)
            base_sys = ntpath.basename(bpath).lower()
            if base_sys:
                target_driver_names.add(base_sys)

            # Resolve full Windows path
            windir = os.environ.get("WINDIR", r"C:\Windows")
            b_lower = bpath.lower()
            if b_lower.startswith("\\systemroot\\"):
                rel = bpath[12:]
                candidate = ntpath.join(windir, rel)
            elif b_lower.startswith("\\??\\"):
                candidate = bpath[4:]
            elif b_lower.startswith("%systemroot%"):
                candidate = ntpath.join(windir, bpath[13:].lstrip("\\/"))
            else:
                candidate = bpath

            if os.path.isfile(candidate):
                driver_file_path = candidate

        # 5. Query Live Kernel Ring-0 Memory via PSAPI
        loaded_drivers = KernelDriverInspector.enumerate_loaded_drivers()
        matched_kernel_drv = None
        for kd in loaded_drivers:
            kd_name = kd.get("driver_name", "").lower()
            kd_path = kd.get("file_path", "").lower()
            if kd_name in target_driver_names:
                matched_kernel_drv = kd
                break
            if driver_file_path and kd_path and ntpath.normpath(driver_file_path).lower() == ntpath.normpath(kd_path).lower():
                matched_kernel_drv = kd
                break
            if any(t in kd_name for t in target_driver_names if len(t) >= 4):
                matched_kernel_drv = kd
                break

        if not driver_file_path and matched_kernel_drv and matched_kernel_drv.get("file_exists"):
            driver_file_path = matched_kernel_drv.get("file_path")

        # 6. Dissect Driver Binary File (PE32+)
        binary_dissection = {}
        kaslr_analysis = {}
        if driver_file_path and os.path.isfile(driver_file_path):
            pe_info = BinaryFormatInspector.inspect(driver_file_path)
            pe_forensics = PeDeepForensicsInspector().inspect(driver_file_path)

            preferred_image_base_str = pe_info.get("image_base", "0x0")
            preferred_image_base = int(preferred_image_base_str, 16) if isinstance(preferred_image_base_str, str) else preferred_image_base_str
            entry_rva_str = pe_info.get("entry_point_rva") or pe_info.get("entry_point") or "0x0"
            entry_rva = int(entry_rva_str, 16) if isinstance(entry_rva_str, str) else (entry_rva_str or 0)

            # KASLR Slide Calculation
            if matched_kernel_drv and matched_kernel_drv.get("kernel_base_int"):
                live_base = matched_kernel_drv["kernel_base_int"]
                kaslr_slide = live_base - preferred_image_base
                live_entry_va = live_base + entry_rva if entry_rva else live_base
                kaslr_analysis = {
                    "live_kernel_base_hex": matched_kernel_drv.get("kernel_image_base"),
                    "preferred_image_base_hex": hex(preferred_image_base),
                    "kaslr_slide_hex": hex(kaslr_slide),
                    "driver_entry_rva": hex(entry_rva) if entry_rva else None,
                    "live_driver_entry_va": hex(live_entry_va) if entry_rva else None,
                    "aslr_mitigation_active": (kaslr_slide != 0),
                }

            # Imports Breakdown
            imports_summary = {}
            for mod, funcs in pe_info.get("imports", {}).get("modules", {}).items():
                imports_summary[mod] = {
                    "total_functions": len(funcs),
                    "sample": funcs[:10]
                }

            binary_dissection = {
                "file_path": driver_file_path,
                "file_size_bytes": os.path.getsize(driver_file_path),
                "format": pe_info.get("format"),
                "architecture": pe_forensics.get("architecture"),
                "preferred_image_base": hex(preferred_image_base),
                "entry_point_rva": hex(entry_rva) if entry_rva else None,
                "total_sections": len(pe_info.get("sections", [])),
                "sections": pe_info.get("sections", []),
                "total_pdata_functions": pe_forensics.get("pdata_functions", {}).get("total_runtime_functions", 0),
                "pdb_correlation": pe_forensics.get("pdb_correlation", {}),
                "imported_modules_count": pe_info.get("imports", {}).get("imported_dlls_count", 0),
                "imported_modules": imports_summary,
            }

        # Compile Layer 1: Physical DevNode & PCIe Topology
        l1_data = {
            "device_instance_id": target_pnp.get("device_instance_id"),
            "hardware_id": target_pnp.get("hardware_id"),
            "hardware_ids": target_pnp.get("hardware_ids", []),
            "compatible_ids": target_pnp.get("compatible_ids", []),
            "class": target_pnp.get("class"),
            "parent_device_id": target_pnp.get("parent_device_id"),
            "is_started": target_pnp.get("is_started"),
            "has_problem": target_pnp.get("has_problem"),
            "problem_code": target_pnp.get("problem_code"),
            "problem_description": target_pnp.get("problem_description"),
            "bus_type": "PCIe" if "pci\\" in str(target_pnp.get("device_instance_id", "")).lower() else ("USB" if "usb\\" in str(target_pnp.get("device_instance_id", "")).lower() else "OTHER"),
        }
        l1_status = "COMPLETE" if l1_data.get("device_instance_id") else "UNAVAILABLE"
        l1_data["layer_status"] = l1_status

        # Compile Layer 2: NDIS Stack & Link Layer Telemetry
        if matched_ip_adapter:
            l2_data = dict(matched_ip_adapter)
            l2_status = "COMPLETE"
        else:
            l2_data = {
                "message": "No matching active NDIS IP interface could be correlated."
            }
            l2_status = "UNAVAILABLE"
        l2_data["layer_status"] = l2_status

        # Compile Layer 3: PnP Driver Registry & INF Provenance
        has_reg = bool(driver_reg_info.get("DriverVersion") or driver_reg_info.get("DriverDesc"))
        l3_data = {
            "driver_key": driver_key,
            "driver_description": driver_reg_info.get("DriverDesc"),
            "driver_version": driver_reg_info.get("DriverVersion"),
            "driver_date": driver_reg_info.get("DriverDate"),
            "provider_name": driver_reg_info.get("ProviderName"),
            "net_cfg_instance_id": driver_reg_info.get("NetCfgInstanceId"),
            "inf_path": driver_reg_info.get("InfPath"),
            "characteristics": driver_reg_info.get("Characteristics"),
            "bus_type": driver_reg_info.get("BusType"),
        }
        l3_status = "COMPLETE" if has_reg else "UNAVAILABLE"
        l3_data["layer_status"] = l3_status

        # Compile Layer 4: SCM Driver Service State
        has_scm = bool(svc_name and (svc_state or scm_config))
        l4_data = {
            "service_name": svc_name,
            "display_name": scm_config.get("display_name") if scm_config else (svc_state.get("display_name") if svc_state else None),
            "state": svc_state.get("state") if svc_state else "UNKNOWN",
            "start_type": scm_config.get("start_type") if scm_config else None,
            "binary_path": scm_config.get("binary_path") if scm_config else None,
        }
        l4_status = "COMPLETE" if has_scm else "UNAVAILABLE"
        l4_data["layer_status"] = l4_status

        # Compile Layer 5: Kernel Driver PE32+ Binary Forensics
        has_l5 = bool(binary_dissection.get("format") and binary_dissection.get("sections"))
        l5_data = dict(binary_dissection) if has_l5 else {
            "driver_file_path": driver_file_path,
            "message": "Driver binary could not be located on disk or parsed as PE32+."
        }
        l5_status = "COMPLETE" if has_l5 else "UNAVAILABLE"
        l5_data["layer_status"] = l5_status

        # Compile Layer 6: Ring-0 Kernel Runtime Memory & KASLR Displacement
        has_l6 = bool(kaslr_analysis.get("kaslr_slide_hex"))
        l6_data = dict(kaslr_analysis) if has_l6 else {
            "message": "Kernel driver is not currently loaded or live memory base could not be resolved via PSAPI."
        }
        l6_status = "COMPLETE" if has_l6 else "UNAVAILABLE"
        l6_data["layer_status"] = l6_status
        l6_data["kaslr_scope"] = "STATIC_DYNAMIC_BASE_DISPLACEMENT"
        l6_data["note"] = "KASLR slide represents the displacement between the PE preferred ImageBase and the live driver kernel base reported by PSAPI; does not perform direct ring-0 memory dereference."

        # Evaluate Overall Multi-Layer Completeness
        layer_statuses = [l1_status, l2_status, l3_status, l4_status, l5_status, l6_status]
        complete_count = layer_statuses.count("COMPLETE")
        if complete_count == 6:
            overall_status = "SUCCESS"
            dossier_completeness = "FULL_6_LAYER_TRACE"
        elif complete_count >= 1:
            overall_status = "PARTIAL"
            dossier_completeness = f"PARTIAL_TRACE_{complete_count}_OF_6"
        else:
            overall_status = "UNAVAILABLE"
            dossier_completeness = "ZERO_LAYERS_RESOLVED"

        return {
            "status": overall_status,
            "dossier_completeness": dossier_completeness,
            "selection_method": selection_method,
            "match_confidence": match_confidence,
            "target_query": target_query,
            "device_name": target_pnp.get("name"),
            "layer_1_physical_bus": l1_data,
            "layer_2_ndis_telemetry": l2_data,
            "layer_3_driver_registry": l3_data,
            "layer_4_scm_service": l4_data,
            "layer_5_driver_binary_forensics": l5_data,
            "layer_6_runtime_kaslr": l6_data,
            "epistemic_scope": "MULTI_LAYER_HARDWARE_TO_KERNEL_CORRELATION",
            "epistemic_classification": "CORRELATED_STATIC_AND_RUNTIME_DEVICE_TRACE"
        }
