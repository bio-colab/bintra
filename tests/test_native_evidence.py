import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from windows_intelligence.system_introspection import native_evidence as native


class TestEvidence(unittest.TestCase):
    def test_battery(self):
        root = ET.fromstring("""<Report xmlns="urn:test"><Batteries><Battery>
            <DesignCapacity>67997</DesignCapacity><FullChargeCapacity>22914</FullChargeCapacity>
            <CycleCount>0</CycleCount></Battery><Battery><DesignCapacity>0</DesignCapacity>
            </Battery></Batteries></Report>""")
        data = native._battery(root)
        self.assertEqual(data["status"], "partial")
        self.assertEqual(data["batteries"][0]["health_pct"], 33.7)
        self.assertIsNone(data["batteries"][1]["health_pct"])
        self.assertEqual(native._battery(ET.Element("Report"))["status"], "no_evidence")

    def test_udp(self):
        from windows_intelligence.system_introspection.network_tables import _udp_rows, UDP_ROWS
        from ipaddress import ip_address
        from socket import htons
        raw = b"\1\0\0\0" + UDP_ROWS[23].pack(ip_address("fe80::1").packed, 4, htons(53), 2)
        self.assertEqual(list(_udp_rows(raw, 23, 2, 53))[0]["local_address"], "[fe80::1%4]:53")
        self.assertEqual(list(_udp_rows(raw, 23, None, 80)), [])
        self.assertEqual(list(_udp_rows(raw, 23, 1, None)), [])
        with self.assertRaises(ValueError):
            list(_udp_rows(raw[:-1], 23, None, None))

    def test_partial_propagation(self):
        report = {"status": "success"}
        def blocked():
            raise PermissionError("private path")
        native._attach(report, "battery", native._collect("powercfg", blocked))
        self.assertEqual(report["status"], "partial")
        self.assertNotIn("private path", str(report))

    def test_usb_scope_and_minimization(self):
        event = """<Event><System><EventID>1006</EventID>
            <TimeCreated SystemTime="2026-12-01T00:00:00.1111111Z"/></System>
            <EventData><Data Name="BusType">7</Data><Data Name="ParentId">private-id</Data>
            <Data Name="SerialNumber">private-serial</Data></EventData></Event>"""
        root = ET.fromstring("<Events>" + event * 2 + event.replace(">7<", ">3<") + "</Events>")
        d = native._summarize("usb", root, {"private-serial": ["registry-1-1"]})
        self.assertEqual(d["counts"], {"storage_event": 2})
        self.assertEqual(len(d["parent_groups"]), 1)
        self.assertIn("registry-1-1", str(d))
        self.assertNotIn("private", str(d))
        self.assertIsNone(d["physical_device_count"])
        with patch.object(native, "LIMIT", 1):
            self.assertEqual(native._summarize("usb", root)["status"], "partial")

    def test_temporal_links(self):
        rows = [dict(source=src, record_id=i, event_id=n, time_utc="2026-12-01T" + stamp + "Z")
                for i, (src, n, stamp) in enumerate([
                    ("power", 12, "00:00:00"), ("wifi", 8001, "00:00:01"),
                    ("power", 41, "00:00:10"), ("power", 6008, "00:00:17"),
                    ("power", 13, "00:10:00"), ("usb", 1006, "00:11:00"),
                    ("power", 41, "00:12:00"), ("power", 6008, "00:20:00")
                ], 1)]
        findings = native._correlate(rows)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["record_ids"], [3, 4])
        self.assertEqual(rows[1]["preceding_boot_record"], 1)
        self.assertNotIn("preceding_boot_record", rows[5])

    def test_isolated_source_failure(self):
        with patch.object(native, "_usbstor", return_value={}), patch.object(
            native, "_events", side_effect=[PermissionError(), {}, {}]
        ):
            result = native._history(30)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["sources"]["usb"]["status"], "error")
        self.assertEqual(result["sources"]["wifi"]["status"], "success")

    def test_wifi_summary_preserves_scope(self):
        event = """<Event><System><EventID>8001</EventID>
            <TimeCreated SystemTime="2026-12-01T00:00:00Z"/></System>
            <EventData><Data Name="SSID">private-name</Data>
            <Data Name="PHYType">802.11ac</Data></EventData></Event>"""
        root = ET.fromstring("<Events>" + event + event.replace("8001", "8002") + "</Events>")
        wifi = native._summarize("wifi", root)
        self.assertEqual(wifi["connection_attributes"]["PHYType"], {"802.11ac": 1})
        self.assertEqual(wifi["connected_names"], 1)
        self.assertNotIn("private-name", str(wifi))
        with patch.object(native, "_usbstor", return_value={}), patch.object(
            native, "_events", side_effect=lambda key, *_: wifi.copy() if key == "wifi" else {}
        ):
            summary = native._history(30)
            detailed = native._history(30, True)
        self.assertEqual(len(detailed.pop("timeline")), 2)
        self.assertEqual(detailed, summary)

    @unittest.skipUnless(os.name == "nt", "Windows")
    def test_no_com_skips_setupapi(self):
        from windows_intelligence.system_introspection import port_inspector as ports
        with patch.object(ports.winreg, "OpenKey", side_effect=FileNotFoundError()), \
                patch.object(ports.PortInspector, "_enrich_with_pnp_hardware") as enrich:
            self.assertEqual(ports.PortInspector.audit_serial_ports()["ports"], [])
            enrich.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows")
    def test_registry_denial(self):
        from windows_intelligence.system_introspection import port_inspector as ports
        with patch.object(ports.winreg, "OpenKey", side_effect=PermissionError()):
            data = ports.PortInspector.audit_all_ports()
        self.assertEqual(data["status"], "partial")
        self.assertEqual(len(data["issues"]), 2)

    @unittest.skipUnless(os.name == "nt", "Windows")
    def test_storage_signed_bytes_and_empty_scan(self):
        import ctypes
        import struct
        from unittest.mock import MagicMock
        from windows_intelligence import NativeDeviceInspector
        kernel = MagicMock()
        kernel.CreateFileW.return_value = 1
        kernel.GetLogicalDrives.return_value = 0
        def query(*args):
            raw = struct.pack("<IIBB??IIIII", 36, 40, 0, 0, False, True, 0, 36, 0, 0, 11)
            ctypes.memmove(args[4], raw + b"\xff\0\0\0SSD\0", 40)
            args[6]._obj.value = 40
            return True
        kernel.DeviceIoControl.side_effect = query
        with patch.object(ctypes, "WinDLL", return_value=kernel):
            result = NativeDeviceInspector.audit_storage_devices(1)
            self.assertEqual(result["physical_drives"][0]["product_id"], "SSD")
            kernel.DeviceIoControl.side_effect = None
            kernel.DeviceIoControl.return_value = False
            result = NativeDeviceInspector.audit_storage_devices(1)
            self.assertEqual(result["status"], "partial")
            self.assertIn("query", [x["stage"] for x in result["issues"]])
