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
    def find_driver(cls, driver_name: str) -> Optional[Dict[str, Any]]:
        """Finds a specific loaded driver by name (e.g. 'nvlddmkm.sys', 'dxgkrnl.sys')."""
        target = driver_name.lower()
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
            if target in d.get("driver_name", "").lower() or target in d.get("file_path", "").lower()
        ]

    @classmethod
    def audit_drivers(cls, *, offset=0, limit=None, driver_name_filter=None) -> Dict[str, Any]:
        """Runs complete kernel driver diagnostic audit."""
        if os.name != "nt":
            return {
                "status": "not_applicable",
                "platform": sys.platform,
                "reason": "KernelDriverInspector requires a Windows NT host system."
            }
        if type(offset) is not int or offset < 0 or (limit is not None and (
                type(limit) is not int or not 1 <= limit <= 256)):
            raise ValueError("offset must be nonnegative and limit must be 1..256")
        drivers, issue, count = cls._inventory()
        if not drivers:
            return dict(status="unavailable", reason=issue, reported_slots=count)
        summary = dict(status="partial" if issue else "success", total_drivers_loaded=count,
                       identified_count=sum(bool(d["driver_name"]) for d in drivers),
                       unresolved_files=sum(not d["file_exists"] for d in drivers))
        if issue:
            summary["reason"] = issue
        if driver_name_filter or limit is not None or offset:
            needle = (driver_name_filter or "").casefold()
            matches = [d for d in drivers if needle in d["driver_name"].casefold()
                       or needle in d["file_path"].casefold()]
            matches.sort(key=lambda d: (d["driver_name"].casefold(), d["file_path"].casefold()))
            end = offset + (limit or (len(matches) if driver_name_filter and not offset else 50))
            page = matches[offset:end]
            if limit is not None or offset:
                page = [{k: v for k, v in d.items() if not k.startswith("kernel_")} for d in page]
            summary["unresolved_files"] = sum(not d["file_exists"] for d in matches)
            return dict(summary, filter=driver_name_filter, matched_count=len(matches), offset=offset,
                        next_offset=end if end < len(matches) else None, drivers=page)

        graphics_drivers = [
            d for d in drivers
            if any(k in d["driver_name"].lower() for k in ("nvlddmkm", "amdkmdag", "igdkmd", "dxgkrnl", "watchdog"))
        ]
        audio_drivers = [
            d for d in drivers
            if any(k in d["driver_name"].lower() for k in ("hdaudio", "portcls", "usbaudio", "realtek"))
        ]

        return {
            **summary,
            "graphics_drivers": graphics_drivers,
            "audio_drivers": audio_drivers,
            "drivers_sample": drivers[:10]
        }
