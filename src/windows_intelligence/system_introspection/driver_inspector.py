# -*- coding: utf-8 -*-
"""
Read-only Windows driver inventory. File visibility does not establish integrity.
"""

import os
import sys
import ctypes
from ctypes import wintypes
from typing import Dict, Any, List, Optional


class KernelDriverInspector:
    """
    Introspects kernel-mode drivers loaded into the Windows kernel virtual address space.
    Retrieves execution bases, file paths, and identifies driver conflict points.
    """

    @classmethod
    def _get_psapi_library(cls):
        """Initializes and returns typed PSAPI library functions."""
        if os.name != "nt":
            return None
        try:
            # PSAPI functions are located in kernel32 on modern Windows, psapi on older
            psapi = getattr(ctypes.windll, "psapi", ctypes.windll.kernel32)

            psapi.EnumDeviceDrivers.restype = wintypes.BOOL
            psapi.EnumDeviceDrivers.argtypes = [
                ctypes.POINTER(ctypes.c_void_p), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
            ]

            psapi.GetDeviceDriverBaseNameW.restype = wintypes.DWORD
            psapi.GetDeviceDriverBaseNameW.argtypes = [
                ctypes.c_void_p, ctypes.c_wchar_p, wintypes.DWORD
            ]

            psapi.GetDeviceDriverFileNameW.restype = wintypes.DWORD
            psapi.GetDeviceDriverFileNameW.argtypes = [
                ctypes.c_void_p, ctypes.c_wchar_p, wintypes.DWORD
            ]

            return psapi
        except Exception:
            return None

    @classmethod
    def _normalize_driver_path(cls, raw_path: str) -> str:
        """Converts internal kernel device paths (\\SystemRoot\\...) to win32 file paths."""
        if not raw_path:
            return ""
        windir = os.environ.get("WINDIR", "C:\\Windows")
        prefix_sys32 = "\\SystemRoot\\System32\\"
        prefix_sysroot = "\\SystemRoot\\"
        if raw_path.startswith(prefix_sys32):
            return os.path.join(windir, "System32", raw_path[len(prefix_sys32):])
        elif raw_path.startswith(prefix_sysroot):
            return os.path.join(windir, raw_path[len(prefix_sysroot):])
        elif raw_path.startswith("\\??\\"):
            return raw_path[4:]
        return raw_path

    @classmethod
    def enumerate_loaded_drivers(cls, max_drivers: int = 512) -> List[Dict[str, Any]]:
        if sys.platform.startswith("linux"):
            return cls._enumerate_drivers_linux(max_drivers=max_drivers)
        return cls._inventory(max_drivers)[0]

    @classmethod
    def _inventory(cls, maximum=65536):
        api = cls._get_psapi_library()
        if not api:
            return [], "psapi_unavailable", None
        needed = wintypes.DWORD()
        width = ctypes.sizeof(ctypes.c_void_p)
        capacity = 512
        for _ in range(4):
            bases = (ctypes.c_void_p * capacity)()
            if not api.EnumDeviceDrivers(bases, ctypes.sizeof(bases), ctypes.byref(needed)):
                return [], "enumeration_failed", None
            count, remainder = divmod(needed.value, width)
            if remainder or not 0 < count <= 65536:
                return [], "invalid_inventory_size", None
            if count <= capacity:
                break
            capacity = count
        else:
            return [], "unstable_inventory", None

        def lookup(fn, base, size):
            buf = ctypes.create_unicode_buffer(size)
            length = fn(base, buf, size)
            return buf.value.strip() if 0 < length < size else ""

        rows = []
        issue = None
        for base in bases[:min(count, max(0, maximum))]:
            if not base:
                issue = "restricted_inventory"
                continue
            name = lookup(api.GetDeviceDriverBaseNameW, base, 260)
            path = cls._normalize_driver_path(lookup(api.GetDeviceDriverFileNameW, base, 1024))
            if not name or not path:
                issue = "incomplete_driver_metadata"
            size = exists = None
            if path and os.path.splitdrive(path)[0].endswith(":"):
                try:
                    size = os.stat(path).st_size
                    exists = True
                except FileNotFoundError:
                    exists = False
                except OSError:
                    pass
            rows.append(dict(driver_name=name, kernel_image_base=hex(base), kernel_base_int=base,
                             file_path=path, file_exists=exists, file_size=size))
        return rows, issue, count

    @classmethod
    def _enumerate_drivers_linux(cls, max_drivers: int = 512) -> List[Dict[str, Any]]:
        """Loaded kernel modules from /proc/modules plus drivers bound to
        sysfs devices. Kernel base addresses are not exposed to unprivileged
        readers on Linux and are reported as None, never invented."""
        drivers: Dict[str, Dict[str, Any]] = {}
        try:
            with open("/proc/modules", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) < 5:
                        continue
                    name = parts[0]
                    drivers[name] = {
                        "driver_name": name,
                        "kernel_image_base": None,
                        "kernel_base_int": None,
                        "file_path": None,
                        "file_exists": None,
                        "file_size": None,
                        "module_size_bytes": int(parts[1]) if parts[1].isdigit() else None,
                        "refcount": int(parts[2]) if parts[2].isdigit() else None,
                        "state": parts[4],
                        "source": "proc_modules",
                        "bound_device_count": 0,
                    }
                    if len(drivers) >= max_drivers:
                        break
        except OSError:
            pass
        # Bound drivers from sysfs (covers built-in drivers /proc/modules
        # omits). Every bus is scanned: restricting to pci/usb/platform/
        # virtio silently dropped bound drivers on cpu, serial-base, nd,
        # faux and other buses. Devices are deduped by canonical path so
        # a device listed under two buses is counted once.
        try:
            buses = sorted(os.listdir("/sys/bus"))
        except OSError:
            buses = []
        seen_devices = set()
        for bus in buses:
            root = f"/sys/bus/{bus}/devices"
            try:
                entries = os.listdir(root)
            except OSError:
                continue
            for entry in entries[:4096]:
                dev_path = os.path.join(root, entry)
                try:
                    driver = os.path.basename(
                        os.readlink(os.path.join(dev_path, "driver")))
                except OSError:
                    continue
                canonical = os.path.realpath(dev_path)
                if canonical in seen_devices:
                    continue
                seen_devices.add(canonical)
                if driver in drivers:
                    drivers[driver]["bound_device_count"] += 1
                elif len(drivers) < max_drivers:
                    drivers[driver] = {
                        "driver_name": driver,
                        "kernel_image_base": None,
                        "kernel_base_int": None,
                        "file_path": None,
                        "file_exists": None,
                        "file_size": None,
                        "module_size_bytes": None,
                        "refcount": None,
                        "state": "BoundToDevice",
                        "source": f"sysfs_{bus}_binding",
                        "bound_device_count": 1,
                    }
        return [drivers[k] for k in sorted(drivers)][:max_drivers]

    @classmethod
    def find_driver(cls, driver_name: str) -> Optional[Dict[str, Any]]:
        """Finds a specific loaded driver by name (e.g. 'nvlddmkm.sys', 'dxgkrnl.sys')."""
        target = driver_name.lower()
        if sys.platform.startswith("linux"):
            for ext in (".sys", ".dll", ".exe", ".ko"):
                if target.endswith(ext):
                    target = target[: -len(ext)]
                    break
            for d in cls.enumerate_loaded_drivers(max_drivers=1024):
                if d.get("driver_name", "").lower().replace("-", "_") == target.replace("-", "_"):
                    return d
            return None
        if not target.endswith(".sys") and not target.endswith(".dll") and not target.endswith(".exe"):
            target += ".sys"

        all_drivers = cls.enumerate_loaded_drivers(max_drivers=1024)
        for d in all_drivers:
            if d.get("driver_name", "").lower() == target:
                return d
        return None

    @classmethod
    def filter_drivers(cls, substring: str) -> List[Dict[str, Any]]:
        """Filters loaded drivers by substring match on name or file path."""
        target = substring.lower()
        all_drivers = cls.enumerate_loaded_drivers(max_drivers=1024)
        return [
            d for d in all_drivers
            if target in (d.get("driver_name") or "").lower()
            or target in (d.get("file_path") or "").lower()
        ]

    @classmethod
    def audit_drivers(cls, *, offset=0, limit=None, driver_name_filter=None) -> Dict[str, Any]:
        """Runs complete kernel driver diagnostic audit."""
        if os.name != "nt" and not sys.platform.startswith("linux"):
            return {
                "status": "not_applicable",
                "platform": sys.platform,
                "reason": "KernelDriverInspector requires a Windows NT host system."
            }
        if type(offset) is not int or offset < 0 or (limit is not None and (
                type(limit) is not int or not 1 <= limit <= 256)):
            raise ValueError("offset must be nonnegative and limit must be 1..256")
        # os.name is the host-family signal the Windows path keys on; a
        # linux sys.platform with os.name == "nt" must take the PSAPI
        # inventory path, not the /proc one.
        linux = sys.platform.startswith("linux") and os.name != "nt"
        if linux:
            drivers = cls.enumerate_loaded_drivers(max_drivers=65536)
            issue, count = None, len(drivers)
        else:
            drivers, issue, count = cls._inventory()
        if not drivers and not linux:
            return dict(status="unavailable", reason=issue, reported_slots=count)
        summary = dict(status="partial" if issue else "success", total_drivers_loaded=count,
                       identified_count=sum(bool(d.get("driver_name")) for d in drivers),
                       unresolved_files=sum(not d.get("file_exists") for d in drivers))
        if issue:
            summary["reason"] = issue
        if driver_name_filter or limit is not None or offset:
            needle = (driver_name_filter or "").casefold()
            matches = [d for d in drivers if needle in (d.get("driver_name") or "").casefold()
                       or needle in (d.get("file_path") or "").casefold()]
            matches.sort(key=lambda d: ((d.get("driver_name") or "").casefold(),
                                        (d.get("file_path") or "").casefold()))
            end = offset + (limit or (len(matches) if driver_name_filter and not offset else 50))
            page = matches[offset:end]
            if limit is not None or offset:
                page = [{k: v for k, v in d.items() if not k.startswith("kernel_")} for d in page]
            summary["unresolved_files"] = sum(not d.get("file_exists") for d in matches)
            return dict(summary, filter=driver_name_filter, matched_count=len(matches), offset=offset,
                        next_offset=end if end < len(matches) else None, drivers=page)

        graphics_drivers = [
            d for d in drivers
            if any(k in d["driver_name"].lower() for k in (
                ("nvidia", "amdgpu", "i915", "nouveau", "radeon", "virtio_gpu", "vmwgfx")
                if linux else
                ("nvlddmkm", "amdkmdag", "igdkmd", "dxgkrnl", "watchdog")))
        ]
        audio_drivers = [
            d for d in drivers
            if any(k in d["driver_name"].lower() for k in (
                ("snd", "hdaudio", "usbaudio", "sof")
                if linux else
                ("hdaudio", "portcls", "usbaudio", "realtek")))
        ]

        return {
**summary,
            **({"platform": sys.platform,
                "audit_method": "LINUX_PROC_MODULES_AND_SYSFS_BINDINGS",
                "proc_modules_available": os.path.exists("/proc/modules"),
                "note": "Kernel base addresses are not exposed on Linux and are reported as null."
                        + ("" if os.path.exists("/proc/modules") else
                           " /proc/modules is absent on this host, so only sysfs-bound drivers are listed; unbound loaded modules cannot be enumerated.")}
               if linux else {}),
            "drivers_sample_truncated": len(drivers) > 10,
            "total_bound_devices": sum(
                d.get("bound_device_count", 0) for d in drivers),
            "graphics_drivers": graphics_drivers,
            "audio_drivers": audio_drivers,
            "drivers_sample": drivers[:10]
        }
