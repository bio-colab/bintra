# -*- coding: utf-8 -*-
"""
File Usage and Lock Inspector via Windows Restart Manager API.
Directly interrogates the Windows Restart Manager (Rstrtmgr.dll) to determine which
processes or services are holding open file handles or locking a resource.
Implements 100% read-only inspection: strictly executes RmStartSession, RmRegisterResources,
and RmGetList, and immediately closes with RmEndSession. NEVER invokes RmShutdown or RmRestart.
"""

import os
import ctypes
from ctypes import wintypes
from typing import Dict, Any

from security._win32 import open_read
from security.file_metadata import file_error


CCH_RM_SESSION_KEY = 32
CCH_RM_MAX_APP_NAME = 255
CCH_RM_MAX_SVC_NAME = 63


class RM_UNIQUE_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwProcessId", wintypes.DWORD),
        ("ProcessStartTime", wintypes.FILETIME)
    ]


class RM_PROCESS_INFO(ctypes.Structure):
    _fields_ = [
        ("Process", RM_UNIQUE_PROCESS),
        ("strAppName", ctypes.c_wchar * (CCH_RM_MAX_APP_NAME + 1)),
        ("strServiceShortName", ctypes.c_wchar * (CCH_RM_MAX_SVC_NAME + 1)),
        ("ApplicationType", wintypes.DWORD),
        ("AppStatus", wintypes.DWORD),
        ("TSSessionId", wintypes.DWORD),
        ("bRestartable", wintypes.BOOL)
    ]


class FileUsageInspector:
    """
    Authoritative read-only file lock detector using the native Windows Restart Manager API.
    Identifies the exact processes (PIDs, application names, services) preventing file deletion,
    modification, or binary swapping without terminating processes or modifying handles.
    """

    APP_TYPE_MAP = {
        0: "RmUnknownApp",
        1: "RmMainWindow",
        2: "RmOtherWindow",
        3: "RmService",
        4: "RmExplorer",
        5: "RmConsole",
        1000: "RmCritical"
    }

    APP_STATUS_MAP = {
        0x0: "RmStatusRunning",
        0x1: "RmStatusStopped",
        0x2: "RmStatusStoppedOther",
        0x4: "RmStatusRestarted",
        0x8: "RmStatusErrorOnStop",
        0x10: "RmStatusErrorOnRestart",
        0x20: "RmStatusShutdownMasked"
    }

    @classmethod
    def _get_restart_manager(cls):
        """Loads and returns typed rstrtmgr.dll functions."""
        if os.name != "nt":
            return None
        try:
            rm = ctypes.windll.rstrtmgr
            rm.RmStartSession.restype = wintypes.DWORD
            rm.RmStartSession.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, ctypes.c_wchar_p]

            rm.RmRegisterResources.restype = wintypes.DWORD
            rm.RmRegisterResources.argtypes = [
                wintypes.DWORD, wintypes.UINT, ctypes.POINTER(ctypes.c_wchar_p),
                wintypes.UINT, ctypes.c_void_p, wintypes.UINT, ctypes.c_void_p
            ]

            rm.RmGetList.restype = wintypes.DWORD
            rm.RmGetList.argtypes = [
                wintypes.DWORD, ctypes.POINTER(wintypes.UINT), ctypes.POINTER(wintypes.UINT),
                ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)
            ]

            rm.RmEndSession.restype = wintypes.DWORD
            rm.RmEndSession.argtypes = [wintypes.DWORD]
            return rm
        except Exception:
            return None

    @classmethod
    def inspect_file_locks(cls, file_path: str) -> Dict[str, Any]:
        """
        Interrogates the Windows Restart Manager to discover all processes and services
        locking or actively accessing the specified file.
        Pure read-only: does NOT shut down or restart processes.
        """
        norm_path = os.path.abspath(file_path)
        try:
            from security import ExecutionGuard, Capability
            ExecutionGuard.request_access(
                component="process_intelligence",
                operation="inspect_file_locks",
                target=norm_path,
                capability=Capability.PROCESS_QUERY,
                access_mode="QUERY"
            )
        except ImportError:
            pass
        try:
            os.stat(norm_path)
        except OSError as exc:
            return {
                "status": "error",
                "readable": False if isinstance(exc, FileNotFoundError) else None,
                **file_error(exc),
                "file_path": norm_path,
                "error": str(exc)
            }

        rm = cls._get_restart_manager()
        if not rm:
            return {
                "status": "error",
                "file_path": norm_path,
                "error": "Windows Restart Manager API is not available on this platform."
            }

        session_handle = wintypes.DWORD(0)
        session_key = (ctypes.c_wchar * (CCH_RM_SESSION_KEY + 1))()

        def api_error(operation: str, code: int) -> Dict[str, Any]:
            # Missing evidence must never be reported as an unlocked file.
            return {
                "status": "error",
                "file_path": norm_path,
                "win32_error": code,
                "operation": operation,
                "error": f"{operation} failed with Win32 error code {code}."
            }

        res_start = rm.RmStartSession(ctypes.byref(session_handle), 0, session_key)
        if res_start != 0:
            error = api_error("RmStartSession", res_start)
            if res_start != 29:
                return error
            try:
                pids = cls._file_user_pids(norm_path)
            except (OSError, AttributeError) as exc:
                return {**error, "fallback_error": str(exc)}
            users = [{"process_id": pid, "application_name": None} for pid in pids]
            return cls._usage_report(norm_path, users, error)

        locking_processes = []
        try:
            file_array = (ctypes.c_wchar_p * 1)(norm_path)
            res_reg = rm.RmRegisterResources(session_handle, 1, file_array, 0, None, 0, None)
            if res_reg != 0:
                return api_error("RmRegisterResources", res_reg)

            n_needed = wintypes.UINT(0)
            n_proc = wintypes.UINT(0)
            reboot_reasons = wintypes.DWORD(0)

            # Initial query to determine buffer size
            res_size = rm.RmGetList(session_handle, ctypes.byref(n_needed), ctypes.byref(n_proc), None, ctypes.byref(reboot_reasons))
            if res_size != 0 and not (res_size == 234 and n_needed.value > 0):  # ERROR_MORE_DATA
                return api_error("RmGetList", res_size)

            if n_needed.value > 0:
                proc_info_array = (RM_PROCESS_INFO * n_needed.value)()
                n_proc.value = n_needed.value
                res_list = rm.RmGetList(
                    session_handle,
                    ctypes.byref(n_needed),
                    ctypes.byref(n_proc),
                    ctypes.byref(proc_info_array),
                    ctypes.byref(reboot_reasons)
                )

                if res_list != 0:
                    return api_error("RmGetList", res_list)
                if n_proc.value:
                    for i in range(n_proc.value):
                        item = proc_info_array[i]
                        pid = item.Process.dwProcessId
                        app_name = item.strAppName.strip()
                        svc_name = item.strServiceShortName.strip() or None
                        app_type_code = item.ApplicationType
                        app_status_code = item.AppStatus

                        locking_processes.append({
                            "process_id": pid,
                            "application_name": app_name,
                            "service_name": svc_name,
                            "application_type": cls.APP_TYPE_MAP.get(app_type_code, f"Type_{app_type_code}"),
                            "application_status": cls.APP_STATUS_MAP.get(app_status_code, f"Status_{app_status_code}"),
                            "terminal_session_id": item.TSSessionId,
                            "is_restartable": bool(item.bRestartable)
                        })

        finally:
            rm.RmEndSession(session_handle)

        return cls._usage_report(norm_path, locking_processes)

    @staticmethod
    def _file_user_pids(path: str) -> list[int]:
        """Query local file users via a metadata-only handle, with bounded retries."""
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create = kernel.CreateFileW
        create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                           wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        create.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        query = ctypes.WinDLL("ntdll").NtQueryInformationFile
        query.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG]
        query.restype = wintypes.ULONG
        handle = create(path, 0, 7, None, 3, 0, None)  # Share read/write/delete, OPEN_EXISTING
        if handle in (None, wintypes.HANDLE(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            word = ctypes.c_size_t
            for capacity in (64, 1024, 16384, 65536):
                ios = (word * 2)()
                # ULONG count, padding to native alignment, then ULONG_PTR process IDs.
                buf = (word * (capacity + 1))()
                status = query(handle, ios, buf, ctypes.sizeof(buf), 47)  # FileProcessIdsUsingFileInformation
                if status in (0x80000005, 0xC0000004, 0xC0000023):
                    continue
                if status:
                    raise OSError(f"File user query failed (NTSTATUS 0x{status:08X})")
                count = buf[0] & 0xFFFFFFFF
                if count > capacity or not (count + 1) * ctypes.sizeof(word) <= ios[1] <= ctypes.sizeof(buf):
                    raise OSError("Invalid file user response size")
                return sorted(set(buf[1:count + 1]))
            raise OSError("File user list exceeds the query limit")
        finally:
            kernel.CloseHandle(handle)

    @staticmethod
    def _usage_report(norm_path, locking_processes, rm_error=None) -> Dict[str, Any]:
        is_in_use = len(locking_processes) > 0

        # Detailed breakdown of usage states (Executing vs DLL vs Restart Manager vs Lock)
        is_actively_executing = False
        is_loaded_as_dll = False
        has_exclusive_lock = False

        # Read-open access and observed file users are independent signals.
        access = {"readable": True}
        try:
            with open_read(norm_path):
                pass
        except OSError as exc:
            access = {"readable": False, **file_error(exc)}
            has_exclusive_lock = access["winerror"] in (32, 33)

        # 2. Check if running process matches image path
        base_name = os.path.basename(norm_path).lower()
        try:
            from .process_inventory import ProcessInventory
            running = ProcessInventory.enumerate_processes(resolve_paths=False, max_processes=8192)
            if rm_error:
                # Names only: do not open unrelated processes to resolve their full image paths.
                names = {p.get("process_id"): p.get("executable_name") for p in running}
                for user in locking_processes:
                    user["application_name"] = names.get(user["process_id"])
            for rp in running:
                if (rp.get("executable_name") or "").lower() != base_name:
                    continue
                rp_path = (ProcessInventory.get_process_image_path(rp["process_id"]) or "").lower()
                if rp_path and os.path.abspath(rp_path) == norm_path.lower():
                    is_actively_executing = True
                    break
        except Exception:
            pass

        # 3. Check if loaded as DLL
        if norm_path.lower().endswith(".dll"):
            try:
                from .module_inventory import ModuleInventory
                hosting = ModuleInventory.find_hosting_processes(base_name)
                if hosting.get("hosting_processes_count", 0) > 0:
                    is_loaded_as_dll = True
            except Exception:
                pass

        usage_classifications = []
        if is_actively_executing:
            usage_classifications.append("PROCESS_EXECUTING")
        if is_loaded_as_dll:
            usage_classifications.append("MODULE_LOADED_DLL")
        if len(locking_processes) > 0:
            usage_classifications.append("FILE_USER_PID" if rm_error else "RESTART_MANAGER_HANDLE")
        if has_exclusive_lock:
            usage_classifications.append("FILE_LOCK_EXCLUSIVE")

        return {
            "status": "success",
            "file_path": norm_path,
            **access,
            "resource_state": "RESOURCE_IN_USE" if (is_in_use or usage_classifications) else "RESOURCE_AVAILABLE",
            "is_locked": has_exclusive_lock or is_in_use,
            "usage_classifications": usage_classifications,
            "usage_breakdown": {
                "is_actively_executing": is_actively_executing,
                "is_loaded_as_dll": is_loaded_as_dll,
                "has_restart_manager_handle": is_in_use and not rm_error,
                "has_exclusive_lock": has_exclusive_lock
            },
            "handle_exclusivity": "POTENTIALLY_SHARED_OR_LOCKED",
            "locking_processes_count": len(locking_processes),
            "locking_processes": locking_processes,
            "audit_method": "WINDOWS_FILE_USER_PIDS" if rm_error else "WINDOWS_RESTART_MANAGER_AND_TOOLHELP32",
            **({"restart_manager_error": rm_error, "usage_scope": "Open file users, sharing mode not inferred"} if rm_error else {}),
            "read_only_guarantee": True
        }
