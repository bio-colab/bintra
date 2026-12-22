# -*- coding: utf-8 -*-
"""
Windows Environment & Compatibility Profiler.
Directly interrogates Windows NT kernel via RtlGetVersion, registry compatibility layers,
and processor architectures without manifest spoofing.
"""

import os
import sys
import platform
import ctypes
from typing import Dict, Any, Optional

try:
    import winreg
except ImportError:
    winreg = None  # Non-Windows fallback for unit testing


class OSVERSIONINFOEXW(ctypes.Structure):
    _fields_ = [
        ("dwOSVersionInfoSize", ctypes.c_ulong),
        ("dwMajorVersion", ctypes.c_ulong),
        ("dwMinorVersion", ctypes.c_ulong),
        ("dwBuildNumber", ctypes.c_ulong),
        ("dwPlatformId", ctypes.c_ulong),
        ("szCSDVersion", ctypes.c_wchar * 128),
        ("wServicePackMajor", ctypes.c_ushort),
        ("wServicePackMinor", ctypes.c_ushort),
        ("wSuiteMask", ctypes.c_ushort),
        ("wProductType", ctypes.c_ubyte),
        ("wReserved", ctypes.c_ubyte),
    ]


class SYSTEM_INFO(ctypes.Structure):
    _fields_ = [
        ("wProcessorArchitecture", ctypes.c_ushort),
        ("wReserved", ctypes.c_ushort),
        ("dwPageSize", ctypes.c_ulong),
        ("lpMinimumApplicationAddress", ctypes.c_void_p),
        ("lpMaximumApplicationAddress", ctypes.c_void_p),
        ("dwActiveProcessorMask", ctypes.c_size_t),
        ("dwNumberOfProcessors", ctypes.c_ulong),
        ("dwProcessorType", ctypes.c_ulong),
        ("dwAllocationGranularity", ctypes.c_ulong),
        ("wProcessorLevel", ctypes.c_ushort),
        ("wProcessorRevision", ctypes.c_ushort),
    ]


class WindowsOSProfiler:
    """
    Interrogates the host Windows operating system to establish an incontrovertible
    environmental baseline for application execution and compatibility auditing.
    """

    ARCH_MAP = {
        0: "x86 (32-bit)",
        5: "ARM",
        6: "Itanium",
        9: "x64 (AMD64)",
        12: "ARM64",
        0xFFFF: "Unknown"
    }

    PRODUCT_TYPE_MAP = {
        1: "Workstation (Client)",
        2: "Domain Controller",
        3: "Server"
    }

    @staticmethod
    def _read_os_release() -> Dict[str, Any]:
        """Parse /etc/os-release (Linux). Values are unquoted; missing file -> {}."""
        data: Dict[str, Any] = {}
        try:
            with open("/etc/os-release", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, _, val = line.partition("=")
                    data[key.strip().lower()] = val.strip().strip('"').strip("'")
        except OSError:
            pass
        return data

    @classmethod
    def get_real_kernel_version(cls) -> Dict[str, Any]:
        """
        Invokes ntdll.RtlGetVersion to read true kernel version,
        bypassing compatibility manifests that cause GetVersionEx to lie.
        """
        if os.name != "nt":
            if sys.platform.startswith("linux"):
                osr = cls._read_os_release()
                uname = platform.uname()
                return {
                    "is_windows": False,
                    "friendly_name": osr.get("pretty_name") or f"Linux {uname.release}",
                    "distro_name": osr.get("name"),
                    "distro_version_id": osr.get("version_id"),
                    "distro_codename": osr.get("version_codename"),
                    "kernel_release": uname.release,
                    "kernel_version": uname.version,
                    "hostname": uname.node,
                    "audit_method": "LINUX_OS_RELEASE_AND_UNAME",
                }
            return {
                "os": platform.system(),
                "release": platform.release(),
                "version": platform.version(),
                "is_windows": False
            }

        osvi = OSVERSIONINFOEXW()
        osvi.dwOSVersionInfoSize = ctypes.sizeof(OSVERSIONINFOEXW)

        try:
            ntdll = ctypes.windll.ntdll
            ntdll.RtlGetVersion.argtypes = [ctypes.c_void_p]
            ntdll.RtlGetVersion.restype = ctypes.c_long
            status = ntdll.RtlGetVersion(ctypes.byref(osvi))
            if status != 0:
                raise OSError(f"RtlGetVersion failed with NTSTATUS: {status}")

            major = osvi.dwMajorVersion
            minor = osvi.dwMinorVersion
            build = osvi.dwBuildNumber
            prod_type = cls.PRODUCT_TYPE_MAP.get(osvi.wProductType, f"Type_{osvi.wProductType}")

            friendly_name = "Windows"
            if major == 10 and minor == 0:
                if build >= 22000:
                    friendly_name = "Windows 11"
                else:
                    friendly_name = "Windows 10"
            elif major == 6:
                if minor == 1:
                    friendly_name = "Windows 7"
                elif minor == 2:
                    friendly_name = "Windows 8"
                elif minor == 3:
                    friendly_name = "Windows 8.1"
            elif major == 5:
                friendly_name = "Windows XP"

            return {
                "is_windows": True,
                "friendly_name": friendly_name,
                "major_version": major,
                "minor_version": minor,
                "build_number": build,
                "service_pack": osvi.szCSDVersion,
                "product_type": prod_type,
                "suite_mask": hex(osvi.wSuiteMask)
            }
        except Exception as e:
            return {
                "is_windows": True,
                "error": str(e),
                "fallback_platform": platform.platform()
            }

    @classmethod
    def get_system_architecture(cls) -> Dict[str, Any]:
        """Retrieves native hardware and host architecture via GetNativeSystemInfo."""
        if os.name != "nt":
            page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else None
            return {
                "native_architecture": platform.machine(),
                "processor_count": os.cpu_count(),
                "page_size": page,
                "allocation_granularity": page,
                "is_windows": False,
                "audit_method": "LINUX_UNAME_AND_SYSCONF" if sys.platform.startswith("linux") else None,
            }

        sys_info = SYSTEM_INFO()
        try:
            k32 = ctypes.windll.kernel32
            k32.GetNativeSystemInfo.argtypes = [ctypes.c_void_p]
            k32.GetNativeSystemInfo.restype = None
            k32.GetNativeSystemInfo(ctypes.byref(sys_info))
            arch_code = sys_info.wProcessorArchitecture
            arch_str = cls.ARCH_MAP.get(arch_code, f"Unknown_Arch_{arch_code}")
            return {
                "native_architecture": arch_str,
                "processor_count": sys_info.dwNumberOfProcessors,
                "page_size": sys_info.dwPageSize,
                "allocation_granularity": sys_info.dwAllocationGranularity
            }
        except Exception as e:
            return {"native_architecture": platform.machine(), "error": str(e)}

    @classmethod
    def get_process_wow64_status(cls) -> Dict[str, Any]:
        """
        Directly checks whether the active process is executing under WOW64
        (Windows 32-bit on Windows 64-bit emulation) via kernel32.IsWow64Process.
        """
        if os.name != "nt":
            return {"is_wow64": False, "reason": "non_windows"}

        try:
            from ctypes import wintypes
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.argtypes = []
            k32.GetCurrentProcess.restype = wintypes.HANDLE
            is_wow64 = wintypes.BOOL(0)
            cur_proc = k32.GetCurrentProcess()
            if hasattr(k32, "IsWow64Process"):
                k32.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
                k32.IsWow64Process.restype = wintypes.BOOL
                if k32.IsWow64Process(cur_proc, ctypes.byref(is_wow64)):
                    return {
                        "is_wow64": bool(is_wow64.value),
                        "emulation_mode": "WOW64 (32-bit process on 64-bit OS)" if is_wow64.value else "Native"
                    }
        except Exception as e:
            return {"is_wow64": False, "error": str(e)}

        return {"is_wow64": False, "emulation_mode": "Native"}

    @classmethod
    def get_registry_os_details(cls) -> Dict[str, Any]:
        """Reads detailed build, releaseId, and installation type from CurrentVersion registry."""
        if not winreg:
            return {}

        details = {}
        reg_path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path, 0, winreg.KEY_READ) as key:
                for val_name in (
                    "ProductName", "DisplayVersion", "ReleaseId", "CurrentBuild",
                    "UBR", "EditionID", "InstallationType", "CurrentVersion"
                ):
                    try:
                        val, _ = winreg.QueryValueEx(key, val_name)
                        details[val_name.lower()] = val
                    except FileNotFoundError:
                        pass
        except Exception:
            pass
        return details

    @classmethod
    def check_app_compatibility_flags(cls, binary_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Inspects Windows Application Compatibility Flags (AppCompatFlags\\Layers)
        in both HKCU and HKLM to detect if Windows is applying compatibility shims
        (e.g. WINXPSP3, RUNASADMIN, HIGHDPIAWARE, 640X480) to the target binary.
        """
        if not winreg or not binary_path:
            return {"compatibility_mode_active": False, "shims": []}

        norm_path = os.path.abspath(binary_path)
        active_shims = []

        sub_key = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers"
        for hive_name, hive in (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)):
            try:
                with winreg.OpenKey(hive, sub_key, 0, winreg.KEY_READ) as key:
                    try:
                        val, _ = winreg.QueryValueEx(key, norm_path)
                        active_shims.append({
                            "hive": hive_name,
                            "path": norm_path,
                            "raw_flags": val,
                            "parsed_shims": [s.strip() for s in val.split() if s.strip()]
                        })
                    except FileNotFoundError:
                        pass
            except Exception:
                pass

        return {
            "binary": norm_path,
            "compatibility_mode_active": len(active_shims) > 0,
            "shims_count": len(active_shims),
            "shims": active_shims
        }


    @classmethod
    def get_resources(cls) -> Dict[str, Any]:
        """Live memory (incl. virtio-balloon) and disk headroom.

        Added 2026-12-22 after an environment read showed the host audit
        reported identity/processes/services but no memory at all, while
        the balloon held 6.44GB of 8.19GB and MemAvailable was 306MB:
        the defining constraint was invisible. Effective RAM is
        MemTotal minus Balloon; pressure is judged on MemAvailable
        against effective RAM, never on the comfortable total.
        """
        import shutil
        out: Dict[str, Any] = {"status": "success"}
        if sys.platform.startswith("linux"):
            mem: Dict[str, int] = {}
            try:
                with open("/proc/meminfo", encoding="utf-8") as fh:
                    for line in fh:
                        parts = line.split()
                        if len(parts) >= 2 and parts[0].endswith(":"):
                            try:
                                mem[parts[0][:-1]] = int(parts[1]) * 1024
                            except ValueError:
                                pass
            except OSError as exc:
                out["memory"] = {"status": "unavailable", "reason": str(exc)}
            else:
                total = mem.get("MemTotal", 0)
                balloon = mem.get("Balloon", 0)
                available = mem.get("MemAvailable", 0)
                effective = total - balloon
                ratio = (available / effective) if effective > 0 else None
                out["memory"] = {
                    "audit_method": "LINUX_PROC_MEMINFO",
                    "total_bytes": total,
                    "balloon_bytes": balloon,
                    "effective_bytes": effective,
                    "available_bytes": available,
                    "free_bytes": mem.get("MemFree", 0),
                    "swap_total_bytes": mem.get("SwapTotal", 0),
                    "swap_free_bytes": mem.get("SwapFree", 0),
                    "available_fraction_of_effective": (
                        round(ratio, 4) if ratio is not None else None),
                    "pressure": ("critical" if ratio is not None and ratio < 0.10
                                 else "high" if ratio is not None and ratio < 0.25
                                 else "normal" if ratio is not None else "unknown"),
                    "note": ("Balloon is host-held RAM the guest cannot use; "
                             "plan on effective_bytes and available_bytes, "
                             "not total_bytes."),
                }
        elif sys.platform == "win32":
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong),
                            ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong),
                            ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong),
                            ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                ratio = (stat.ullAvailPhys / stat.ullTotalPhys
                         if stat.ullTotalPhys else None)
                out["memory"] = {
                    "audit_method": "WIN32_GLOBAL_MEMORY_STATUS_EX",
                    "total_bytes": stat.ullTotalPhys,
                    "balloon_bytes": 0,
                    "effective_bytes": stat.ullTotalPhys,
                    "available_bytes": stat.ullAvailPhys,
                    "load_percent": stat.dwMemoryLoad,
                    "available_fraction_of_effective": (
                        round(ratio, 4) if ratio is not None else None),
                    "pressure": ("critical" if ratio is not None and ratio < 0.10
                                 else "high" if ratio is not None and ratio < 0.25
                                 else "normal" if ratio is not None else "unknown"),
                }
            else:
                out["memory"] = {"status": "unavailable",
                                 "reason": "GlobalMemoryStatusEx failed"}
        else:
            out["memory"] = {"status": "not_applicable", "platform": sys.platform}
        disks = []
        for path in ("/", os.path.expanduser("~")):
            try:
                usage = shutil.disk_usage(path)
            except OSError:
                continue
            entry = {"path": path, "total_bytes": usage.total,
                     "free_bytes": usage.free,
                     "free_fraction": round(usage.free / usage.total, 4)
                     if usage.total else None}
            if entry not in disks:
                disks.append(entry)
        out["disks"] = disks
        return out


    @classmethod
    def get_environment(cls) -> Dict[str, Any]:
        """Environment perception parity layer (Elias order 2026-12-22:
        BINTRA must see everything the agent sees inside the VM).
        Read-only OS surfaces: kernel cmdline (credential values masked,
        host channels declared by presence, never contacted), mounts,
        namespaces, cgroup limits, capabilities, LSM, routes, DNS,
        uptime. Host/sandbox internals stay declared unreachable.
        """
        if not sys.platform.startswith("linux"):
            return {"status": "not_applicable", "platform": sys.platform}
        out: Dict[str, Any] = {"status": "success",
                               "audit_method": "LINUX_PROC_SYSFS_ENVIRONMENT"}
        def _read(path):
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    return fh.read().strip()
            except OSError:
                return None
        raw_cmdline = _read("/proc/cmdline") or ""
        params, host_channels = {}, []
        for token in raw_cmdline.split():
            key, _, value = token.partition("=")
            if "credential" in key:
                # Presence and channel kind only; never the value.
                kind = value.split(":")[1] if ":" in value else "present"
                host_channels.append({"kind": kind, "source": key,
                                      "contacted": False})
                params[key] = "<masked>"
            elif value.startswith("http://169.254.") or "169.254.169.254" in value:
                host_channels.append({"kind": "metadata_endpoint",
                                      "source": key, "contacted": False})
                params[key] = "<link-local metadata endpoint>"
            else:
                params[key] = value or True
        out["kernel_cmdline"] = params
        out["host_channels_declared"] = host_channels
        mounts = []
        for line in (_read("/proc/mounts") or "").splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] in ("overlay", "tmpfs", "btrfs", "ext4", "xfs"):
                mounts.append({"source": parts[0], "target": parts[1],
                               "type": parts[2],
                               "read_only": "ro" in parts[3].split(",")})
        out["mounts"] = mounts[:64]
        out["mounts_truncated"] = len(mounts) > 64
        def _ns(pid):
            result = {}
            try:
                for name in os.listdir(f"/proc/{pid}/ns"):
                    try:
                        result[name] = os.readlink(f"/proc/{pid}/ns/{name}")
                    except OSError:
                        pass
            except OSError:
                pass
            return result
        self_ns, init_ns = _ns("self"), _ns(1)
        out["namespaces"] = {
            "self": self_ns, "init": init_ns,
            "shared_with_init": sorted(k for k in self_ns
                                       if self_ns.get(k) == init_ns.get(k)),
            "private": sorted(k for k in self_ns
                              if self_ns.get(k) != init_ns.get(k)),
        }
        limits = {}
        for name in ("memory.max", "cpu.max", "pids.max", "memory.current"):
            value = _read(f"/sys/fs/cgroup/{name}")
            if value is not None:
                limits[name] = value
        out["cgroup_limits"] = limits or {
            "declared": "no memory/cpu/pids max at cgroup root; "
                        "effective limit is host balloon, see resources"}
        out["cgroup_path"] = _read("/proc/self/cgroup")
        caps = {}
        for line in (_read("/proc/self/status") or "").splitlines():
            if line.startswith("Cap"):
                key, _, value = line.partition(":")
                caps[key] = value.strip()
        out["capabilities"] = caps
        lsm = _read("/sys/kernel/security/lsm")
        out["lsm"] = (lsm.split(",") if lsm else
                      str(params.get("lsm", "")).split(",") if params.get("lsm") else [])
        out["lsm_source"] = "securityfs" if lsm else "kernel_cmdline"
        out["yama_ptrace_scope"] = _read("/proc/sys/kernel/yama/ptrace_scope")
        routes = []
        for line in (_read("/proc/net/route") or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 8:
                routes.append({"iface": parts[0], "destination": parts[1],
                               "gateway": parts[2], "flags": parts[3]})
        out["routes"] = routes
        dns = [line.split()[1] for line in (_read("/etc/resolv.conf") or "").splitlines()
               if line.startswith("nameserver") and len(line.split()) > 1]
        out["dns_servers"] = dns
        uptime = _read("/proc/uptime")
        out["uptime_seconds"] = float(uptime.split()[0]) if uptime else None
        users = []
        for line in (_read("/etc/passwd") or "").splitlines():
            parts = line.split(":")
            if len(parts) >= 7:
                users.append({"name": parts[0], "uid": int(parts[2]),
                              "shell": parts[6]})
        out["users"] = users
        out["login_users"] = [u["name"] for u in users
                              if u["shell"] not in ("/usr/sbin/nologin", "/bin/false")]
        dpkg_status = _read("/var/lib/dpkg/status") or ""
        out["installed_packages"] = dpkg_status.count("\nPackage:") + (
            1 if dpkg_status.startswith("Package:") else 0)
        out["timezone"] = _read("/etc/timezone")
        # Privilege-escalation surface (read-only): SUID/SGID binaries,
        # scheduled tasks, world-writable system dirs. Evidence only.
        import glob as _glob
        import stat as _stat
        suid, sgid = [], []
        for _d in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
            for _f in _glob.glob(_d + "/*"):
                try:
                    _m = os.stat(_f).st_mode
                except OSError:
                    continue
                _rp = os.path.realpath(_f)
                if _m & _stat.S_ISUID and _rp not in suid:
                    suid.append(_rp)
                if _m & _stat.S_ISGID and _rp not in sgid:
                    sgid.append(_rp)
        out["privilege_surface"] = {
            "suid_binaries": sorted(suid)[:128], "suid_count": len(suid),
            "sgid_binaries": sorted(sgid)[:128], "sgid_count": len(sgid),
            "cron_dirs": [d for d in ("/etc/cron.d", "/etc/cron.daily",
                                      "/var/spool/cron/crontabs")
                          if os.path.isdir(d)],
            "world_writable_system_dirs": [
                d for d in ("/etc", "/usr/bin", "/usr/local/bin")
                if os.path.isdir(d) and os.stat(d).st_mode & 0o002],
        }
        out["unreachable_declared"] = [
            "host and sandbox service internals (other pid namespace)",
            "other-process memory (yama, no CAP_SYS_PTRACE)",
            "credential stores and metadata contents (never fetched)",
            "kernel modules list (/proc/modules absent on this host)",
        ]
        return out

    @classmethod
    def profile(cls, binary_path: Optional[str] = None) -> Dict[str, Any]:
        """Generates comprehensive OS environmental profile."""
        if sys.platform.startswith("linux"):
            return {
                "status": "success",
                "platform": sys.platform,
                "audit_method": "LINUX_OS_RELEASE_AND_UNAME",
                "kernel": cls.get_real_kernel_version(),
                "architecture": cls.get_system_architecture(),
                "process_wow64": {"is_wow64": False, "emulation_mode": "Native",
                                  "reason": "linux_no_wow64"},
                "registry_info": {},
                "os_release": cls._read_os_release(),
                "resources": cls.get_resources(),
                "environment": cls.get_environment(),
                "compatibility_shims": (
                    {"compatibility_mode_active": False, "shims": [],
                     "reason": "Windows AppCompat layers do not exist on Linux"}
                    if binary_path else None),
            }
        if sys.platform != "win32":
            return {
                "status": "not_applicable",
                "platform": sys.platform,
                "error": "Windows OS Profiler requires a Windows host system."
            }
        kernel = cls.get_real_kernel_version()
        arch = cls.get_system_architecture()
        process_wow64 = cls.get_process_wow64_status()
        reg_info = cls.get_registry_os_details()
        compat = cls.check_app_compatibility_flags(binary_path) if binary_path else None

        report = {
            "status": "success",
            "kernel": kernel,
            "architecture": arch,
            "process_wow64": process_wow64,
            "registry_info": reg_info,
            "resources": cls.get_resources()
        }
        if binary_path:
            from security.file_metadata import file_error, file_metadata
            try:
                report["file_metadata"] = file_metadata(os.stat(binary_path))
            except OSError as exc:
                report["file_metadata"] = {"status": "error", **file_error(exc)}
        if compat:
            report["compatibility_shims"] = compat
        return report
