"""
Bintra Port Inspector: Serial (COM), Parallel (LPT), and USB-to-UART Bridge Diagnostics.
Strictly read-only introspection of physical and virtual communication ports on Windows NT.

Capabilities:
1. Enumerates registered active COM ports via HKLM\\HARDWARE\\DEVICEMAP\\SERIALCOMM.
2. Enumerates legacy parallel printer ports via HKLM\\HARDWARE\\DEVICEMAP\\PARALLEL PORTS.
3. Correlates COM ports with PnP DevNodes to identify USB-to-UART bridge controllers (FTDI, CH340, CP210x, PL2303).
4. Passive non-disruptive DCB line configuration & modem status signal queries (CTS/DSR/RING/DCD).
5. Fail-closed ExecutionGuard mediation and zero-dependency ctypes/winreg execution.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Any, Dict, List, Optional

if os.name == "nt":
    import ctypes
    from ctypes import wintypes
    import winreg
else:
    ctypes = None
    wintypes = None
    winreg = None


class PortInspector:
    """
    Diagnostic auditor for Windows serial communication ports, parallel ports,
    and USB bridge controllers.
    """

    # Win32 Modem Status Flags (GetCommModemStatus)
    MS_CTS_ON = 0x0010   # Clear To Send (CTS) status is on
    MS_DSR_ON = 0x0020   # Data Set Ready (DSR) status is on
    MS_RING_ON = 0x0040  # Ring Indicator (RI) status is on
    MS_RLSD_ON = 0x0080  # Receive Line Signal Detect (RLSD / Carrier Detect) is on

    # Parity names
    PARITY_MAP = {
        0: "NOPARITY",
        1: "ODDPARITY",
        2: "EVENPARITY",
        3: "MARKPARITY",
        4: "SPACEPARITY"
    }

    # Stop bits names
    STOPBITS_MAP = {
        0: "ONESTOPBIT (1.0)",
        1: "ONE5STOPBITS (1.5)",
        2: "TWOSTOPBITS (2.0)"
    }


    _LINUX_SERIAL_PREFIXES = ("ttyS", "ttyUSB", "ttyACM", "ttyAMA", "ttyO", "ttyXRUSB", "rfcomm")

    @classmethod
    def _audit_serial_ports_linux(cls, include_modem_status=False, target_port=None):
        """Serial devices from /dev and /sys/class/tty. A tty with no backing
        device link (console, ptmx, virtual terminals) is not a serial port."""
        ports = []
        inaccessible = 0
        try:
            tty_entries = sorted(os.listdir("/sys/class/tty"))
        except OSError:
            tty_entries = []
            inaccessible += 1
        for entry in tty_entries:
            if not entry.startswith(cls._LINUX_SERIAL_PREFIXES):
                continue
            dev_path = f"/dev/{entry}"
            if target_port and target_port not in (entry, dev_path):
                continue
            sysfs = f"/sys/class/tty/{entry}"
            driver = None
            try:
                driver = os.path.basename(os.readlink(os.path.join(sysfs, "device", "driver")))
            except OSError:
                pass
            # ttyS sysfs entries are pre-registered placeholders: the kernel
            # creates ttyS0..ttyS31 whether or not a UART exists. The sysfs
            # "type" attribute is the detected UART type; 0 (PORT_UNKNOWN)
            # means no hardware was detected (cycle-2 ground truth on this
            # VM: 31 of 32 ttyS entries have type=0, 28 also port=0x0/irq=0,
            # and none has a /dev node). Such entries must not be counted
            # or classified as physical UARTs.
            uart_type = None
            if entry.startswith("ttyS"):
                try:
                    with open(os.path.join(sysfs, "type")) as _tf:
                        uart_type = int(_tf.read().strip())
                except (OSError, ValueError):
                    uart_type = None
            is_placeholder = entry.startswith("ttyS") and uart_type == 0
            if entry.startswith("ttyUSB"):
                ptype = "USB_SERIAL_PORT"
            elif entry.startswith("ttyACM"):
                ptype = "USB_CDC_ACM_PORT"
            elif entry.startswith("rfcomm"):
                ptype = "BLUETOOTH_SERIAL_PORT"
            elif is_placeholder:
                ptype = "UNDETECTED_UART_PLACEHOLDER"
            elif entry.startswith("ttyS"):
                ptype = "STANDARD_PHYSICAL_UART"
            else:
                ptype = "SOC_UART_PORT"
            info = {
                "port_name": dev_path,
                "device_map_path": sysfs,
                "port_type": ptype,
                "is_virtual_or_usb": entry.startswith(("ttyUSB", "ttyACM", "rfcomm")),
                "driver": driver,
                "device_node_exists": os.path.exists(dev_path),
                "uart_type_code": uart_type,
                "is_undetected_placeholder": is_placeholder,
            }
            if include_modem_status:
                info["comm_state"] = cls.inspect_comm_status(dev_path)
            ports.append(info)
            if len(ports) >= 256:
                break
        placeholders = sum(1 for p in ports if p.get("is_undetected_placeholder"))
        return {
            "status": "success",
            "platform": sys.platform,
            "audit_method": "LINUX_SYSFS_TTY_AND_DEV",
            # total_ports counts detected ports only; undetected ttyS
            # placeholders are listed for transparency but counted apart.
            "total_ports": len(ports) - placeholders,
            "detected_ports_count": len(ports) - placeholders,
            "undetected_placeholder_count": placeholders,
            "ports": ports,
            "inaccessible_count": inaccessible,
            "epistemic_classification": "LINUX_SYSFS_TTY",
        }

    @classmethod
    def _audit_parallel_ports_linux(cls):
        ports = []
        for root, prefixes in (("/dev", ("lp",)), ("/sys/class/parport", ("parport",))):
            try:
                entries = sorted(os.listdir(root))
            except OSError:
                continue
            for entry in entries:
                if any(entry.startswith(p) and entry[len(p):].isdigit() for p in prefixes):
                    ports.append({
                        "port_name": os.path.join(root, entry),
                        "device_map_path": os.path.join(root, entry),
                    })
        # /dev/lp0 and /sys/class/parport/parport0 describe the same port
        seen = set()
        unique = []
        for port in ports:
            num = "".join(ch for ch in os.path.basename(port["port_name"]) if ch.isdigit())
            if num in seen:
                continue
            seen.add(num)
            unique.append(port)
        return {
            "status": "success",
            "platform": sys.platform,
            "audit_method": "LINUX_DEV_AND_SYSFS_PARPORT",
            "total_ports": len(unique),
            "ports": unique,
        }

    @classmethod
    def _inspect_comm_status_linux(cls, port_name: str) -> Dict[str, Any]:
        """termios line config + TIOCMGET modem pins, opened non-blocking
        with O_NOCTTY so the port is never claimed or reset."""
        import fcntl
        import struct
        import termios
        path = port_name if port_name.startswith("/dev/") else f"/dev/{port_name}"
        if not os.path.exists(path):
            return {"accessible": False, "is_busy_or_locked": False,
                    "message": f"Port device does not exist: {path}",
                    "audit_method": "LINUX_TERMIOS"}
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
        except OSError as exc:
            return {"accessible": False,
                    "is_busy_or_locked": exc.errno in (13, 16),
                    "errno": exc.errno,
                    "message": f"open failed: {exc.strerror}",
                    "audit_method": "LINUX_TERMIOS"}
        try:
            res: Dict[str, Any] = {"accessible": True, "is_busy_or_locked": False,
                                   "audit_method": "LINUX_TERMIOS"}
            try:
                attrs = termios.tcgetattr(fd)
                ispeed, ospeed = attrs[4], attrs[5]
                baud = termios.B38400 and ospeed
                res["line_config"] = {
                    "baud_rate": baud,
                    "input_speed_code": ispeed,
                    "output_speed_code": ospeed,
                    "data_bits": {termios.CS5: 5, termios.CS6: 6,
                                  termios.CS7: 7, termios.CS8: 8}.get(
                                      attrs[2] & termios.CSIZE),
                    "parity": ("EVENPARITY" if attrs[2] & termios.PARENB
                               and not attrs[2] & termios.PARODD else
                               "ODDPARITY" if attrs[2] & termios.PARENB else "NOPARITY"),
                    "stop_bits": "TWOSTOPBITS (2.0)" if attrs[2] & termios.CSTOPB
                                 else "ONESTOPBIT (1.0)",
                }
            except Exception as exc:
                res["line_config_error"] = str(exc)
            try:
                raw = fcntl.ioctl(fd, termios.TIOCMGET, struct.pack("I", 0))
                val = struct.unpack("I", raw)[0]
                res["modem_status_pins"] = {
                    "clear_to_send_cts": bool(val & termios.TIOCM_CTS),
                    "data_set_ready_dsr": bool(val & termios.TIOCM_DSR),
                    "ring_indicator_ri": bool(val & termios.TIOCM_RI),
                    "carrier_detect_dcd": bool(val & termios.TIOCM_CD),
                    "raw_modem_status": hex(val),
                }
            except Exception as exc:
                res["modem_status_error"] = str(exc)
            return res
        finally:
            os.close(fd)

    @classmethod
    def audit_serial_ports(
        cls,
        include_modem_status: bool = False,
        target_port: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Enumerates all active COM ports registered in the Windows kernel device map.
        Correlates each port with its PnP device instance and USB bridge controller identity.
        """
        if sys.platform.startswith("linux"):
            return cls._audit_serial_ports_linux(
                include_modem_status=include_modem_status, target_port=target_port)
        if os.name != "nt":
            return {
                "status": "not_applicable",
                "message": "Serial port inspection requires a Windows NT host.",
                "total_ports": 0,
                "ports": []
            }

        ports_list = []
        try:
            # 1. Read kernel serial communication device map
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DEVICEMAP\SERIALCOMM",
                0,
                winreg.KEY_READ
            ) as key:
                idx = 0
                while True:
                    try:
                        val_name, val_data, _ = winreg.EnumValue(key, idx)
                        idx += 1
                        port_name = str(val_data).strip()
                        if target_port and port_name.upper() != target_port.upper():
                            continue

                        val_upper = str(val_name).upper()
                        port_info = {
                            "port_name": port_name,
                            "device_map_path": str(val_name),
                            "port_type": cls._classify_port_type(val_name, port_name),
                            "is_virtual_or_usb": any(tok in val_upper for tok in ("VCP", "USB", "FTDI", "SILABSER", "PROLIFIC", "CH34", "WCH", "BTH")),
                        }

                        if include_modem_status:
                            port_info["comm_state"] = cls.inspect_comm_status(port_name)

                        ports_list.append(port_info)
                    except OSError as exc:
                        if getattr(exc, "winerror", None) != 259:  # ERROR_NO_MORE_ITEMS
                            raise
                        break
        except FileNotFoundError:
            # No serial ports registered on this machine
            pass
        except Exception as reg_err:
            return {
                "status": "error",
                "message": f"Failed to query SERIALCOMM registry map: {reg_err}",
                "total_ports": 0,
                "ports": []
            }

        # 2. Correlate with PnP Device Manager to enrich with bridge controller and hardware details
        pnp_error = None
        try:
            if ports_list:
                cls._enrich_with_pnp_hardware(ports_list)
        except Exception as pnp_exc:
            pnp_error = str(pnp_exc)

        res: Dict[str, Any] = {
            "status": "success",
            "total_ports": len(ports_list),
            "ports": ports_list,
            "epistemic_classification": "WINDOWS_KERNEL_DEVICEMAP_SERIALCOMM"
        }
        if pnp_error:
            res["status"] = "partial"
            res["pnp_enrichment_error"] = pnp_error
        return res

    @classmethod
    def audit_parallel_ports(cls) -> Dict[str, Any]:
        """
        Enumerates legacy IEEE 1284 parallel printer ports (LPT1, LPT2) registered on the host.
        """
        if sys.platform.startswith("linux"):
            return cls._audit_parallel_ports_linux()
        if os.name != "nt":
            return {
                "status": "not_applicable",
                "message": "Parallel port inspection requires a Windows NT host.",
                "total_ports": 0,
                "ports": []
            }

        parallel_ports = []
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DEVICEMAP\PARALLEL PORTS",
                0,
                winreg.KEY_READ
            ) as key:
                idx = 0
                while True:
                    try:
                        val_name, val_data, _ = winreg.EnumValue(key, idx)
                        idx += 1
                        parallel_ports.append({
                            "port_name": str(val_data).strip(),
                            "device_map_path": str(val_name),
                        })
                    except OSError as exc:
                        if getattr(exc, "winerror", None) != 259:  # ERROR_NO_MORE_ITEMS
                            raise
                        break
        except FileNotFoundError:
            pass
        except Exception as reg_err:
            return {
                "status": "error",
                "message": f"Failed to query PARALLEL PORTS registry map: {reg_err}",
                "total_ports": 0,
                "ports": []
            }

        return {
            "status": "success",
            "total_ports": len(parallel_ports),
            "ports": parallel_ports
        }

    @classmethod
    def inspect_comm_status(cls, port_name: str) -> Dict[str, Any]:
        """
        Passively queries the DCB line parameters (baud rate, parity, stop bits) and
        modem status pin voltages (CTS, DSR, RING, DCD) for a specific COM port.
        Uses GENERIC_READ and OPEN_EXISTING without altering hardware state.
        """
        if sys.platform.startswith("linux"):
            return cls._inspect_comm_status_linux(port_name)
        if os.name != "nt":
            return {"status": "not_applicable"}

        clean_name = port_name.upper().strip()
        device_path = f"\\\\.\\{clean_name}"

        GENERIC_READ = 0x80000000
        FILE_SHARE_READ = 0x00000001
        OPEN_EXISTING = 3
        FILE_ATTRIBUTE_NORMAL = 0x00000080

        # Define Win32 DCB structure
        class _DCB(ctypes.Structure):
            _fields_ = [
                ("DCBlength", wintypes.DWORD),
                ("BaudRate", wintypes.DWORD),
                ("Flags", wintypes.DWORD),
                ("wReserved", wintypes.WORD),
                ("XonLim", wintypes.WORD),
                ("XoffLim", wintypes.WORD),
                ("ByteSize", ctypes.c_byte),
                ("Parity", ctypes.c_byte),
                ("StopBits", ctypes.c_byte),
                ("XonChar", ctypes.c_char),
                ("XoffChar", ctypes.c_char),
                ("ErrorChar", ctypes.c_char),
                ("EofChar", ctypes.c_char),
                ("EvtChar", ctypes.c_char),
                ("wReserved1", wintypes.WORD),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE
        ]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.GetCommState.restype = wintypes.BOOL
        k32.GetCommState.argtypes = [wintypes.HANDLE, ctypes.POINTER(_DCB)]
        k32.GetCommModemStatus.restype = wintypes.BOOL
        k32.GetCommModemStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]

        INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

        handle = k32.CreateFileW(
            device_path,
            GENERIC_READ,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None
        )

        if handle == INVALID_HANDLE_VALUE or handle is None or handle == 0:
            err = ctypes.get_last_error()
            is_busy = err in (5, 32)  # ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION
            return {
                "accessible": False,
                "is_busy_or_locked": is_busy,
                "win32_error": err,
                "message": "Port is currently in-use by another application" if is_busy else f"CreateFileW failed with error {err}"
            }

        try:
            dcb = _DCB()
            dcb.DCBlength = ctypes.sizeof(_DCB)
            has_dcb = bool(k32.GetCommState(handle, ctypes.byref(dcb)))

            modem_stat = wintypes.DWORD(0)
            has_modem = bool(k32.GetCommModemStatus(handle, ctypes.byref(modem_stat)))

            res: Dict[str, Any] = {
                "accessible": True,
                "is_busy_or_locked": False,
            }

            if has_dcb:
                res["line_config"] = {
                    "baud_rate": int(dcb.BaudRate),
                    "data_bits": int(dcb.ByteSize),
                    "parity": cls.PARITY_MAP.get(int(dcb.Parity), f"UNKNOWN_{dcb.Parity}"),
                    "stop_bits": cls.STOPBITS_MAP.get(int(dcb.StopBits), f"UNKNOWN_{dcb.StopBits}"),
                }

            if has_modem:
                val = modem_stat.value
                res["modem_status_pins"] = {
                    "clear_to_send_cts": bool(val & cls.MS_CTS_ON),
                    "data_set_ready_dsr": bool(val & cls.MS_DSR_ON),
                    "ring_indicator_ri": bool(val & cls.MS_RING_ON),
                    "carrier_detect_dcd": bool(val & cls.MS_RLSD_ON),
                    "raw_modem_status": hex(val),
                }

            return res
        finally:
            k32.CloseHandle(handle)

    @classmethod
    def audit_all_ports(cls, include_modem_status: bool = False,
                        target_port: Optional[str] = None) -> Dict[str, Any]:
        """
        Unified audit combining serial COM ports, parallel ports, and detected hardware controllers.
        """
        if os.name != "nt" and not sys.platform.startswith("linux"):
            return {
                "status": "not_applicable",
                "host_os": sys.platform,
                "message": "Port inspection requires a Windows NT host.",
                "total_ports": 0,
                "serial_ports_count": 0,
                "serial_ports": [],
                "parallel_ports_count": 0,
                "parallel_ports": [],
            }

        # Cycle-5 ground truth: --port/--port_name was silently ignored in
        # the default "all" mode (CLI and MCP), returning every port.
        ser = cls.audit_serial_ports(include_modem_status=include_modem_status,
                                     target_port=target_port)
        par = cls.audit_parallel_ports()
        par_ports = par.get("ports", [])
        if target_port:
            par_ports = [p for p in par_ports
                         if target_port in (p.get("port_name"),
                                            p.get("port_name", "").rsplit("/", 1)[-1])]

        issues = [{"source": name, "status": data["status"],
                   "detail": data.get("message") or data.get("pnp_enrichment_error")}
                  for name, data in (("serial", ser), ("parallel", par))
                  if data["status"] != "success"]
        return {
            "status": "partial" if issues else "success",
            "issues": issues,
            "host_os": sys.platform,
            **({"audit_method": "LINUX_SYSFS_TTY_AND_DEV"}
               if sys.platform.startswith("linux") else {}),
            "serial_ports_count": ser.get("total_ports", 0),
            "undetected_placeholder_count": ser.get("undetected_placeholder_count", 0),
            "serial_ports": ser.get("ports", []),
            "target_port": target_port,
            "parallel_ports_count": len(par_ports),
            "parallel_ports": par_ports,
        }

    # --- Private Helpers ---

    @staticmethod
    def _classify_port_type(device_map_path: str, port_name: str) -> str:
        d_lower = device_map_path.lower()
        if "vcp" in d_lower or "silabser" in d_lower:
            return "USB_VIRTUAL_COM_PORT"
        if "ftdi" in d_lower:
            return "FTDI_SERIAL_PORT"
        if "prolific" in d_lower:
            return "PROLIFIC_SERIAL_PORT"
        if "ch34" in d_lower or "wch" in d_lower:
            return "WCH_CH34X_SERIAL_PORT"
        if "bth" in d_lower:
            return "BLUETOOTH_SERIAL_PORT"
        if "usbser" in d_lower:
            return "USB_CDC_SERIAL_PORT"
        if "serial" in d_lower:
            return "STANDARD_PHYSICAL_UART"
        return "UNKNOWN_SERIAL_INTERFACE"

    @classmethod
    def _enrich_with_pnp_hardware(cls, ports_list: List[Dict[str, Any]]) -> None:
        """Enriches ports with vendor, bridge model, and PnP hardware IDs from device manager."""
        from windows_intelligence.system_introspection.device_inspector import NativeDeviceInspector
        from windows_intelligence.device_intelligence.device_identity import DeviceIdentity

        devices = NativeDeviceInspector.enumerate_devices(max_devices=2048)
        if not devices:
            return

        # Prioritize Ports/Modem PnP classes before falling back to general devices
        prioritized = sorted(
            devices,
            key=lambda d: 0 if str(d.get("class") or "").lower() in ("ports", "modem") else 1,
        )

        for p in ports_list:
            p_name = p.get("port_name", "").upper()
            if not p_name:
                continue

            token_re = re.compile(rf"(?:^|\b|\(){re.escape(p_name)}(?:\)|$|\b)")
            matched = None
            for d in prioritized:
                f_name = str(d.get("friendly_name") or d.get("name") or "").upper()
                d_desc = str(d.get("description") or "").upper()
                if token_re.search(f_name) or token_re.search(d_desc):
                    matched = d
                    break

            if matched:
                identity = DeviceIdentity.parse_device_instance(matched)
                p["hardware_details"] = {
                    "friendly_name": matched.get("friendly_name") or matched.get("name") or matched.get("description"),
                    "device_instance_id": matched.get("device_instance_id"),
                    "vendor_id": identity.get("vendor_id"),
                    "vendor_name": identity.get("vendor_name"),
                    "device_id": identity.get("device_id"),
                    "serial_bridge_model": identity.get("serial_bridge_model"),
                    "bound_driver_service": matched.get("service"),
                    "driver_key": matched.get("driver_key"),
                    "has_problem": matched.get("has_problem", False),
                    "problem_code": matched.get("problem_code", 0),
                    "problem_description": matched.get("problem_description", "Healthy"),
                    "problem_name": matched.get("problem_name", "CM_PROB_OK"),
                }
                if identity.get("serial_bridge_model"):
                    p["bridge_identity"] = identity.get("serial_bridge_model")
                    p["is_usb_serial_bridge"] = True
