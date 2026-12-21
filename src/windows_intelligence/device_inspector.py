# -*- coding: utf-8 -*-
"""
Windows Graphics, DirectX, and Hardware Subsystem Inspector.
Interrogates GPU display adapters, driver versions, and legacy DirectX runtimes (DDraw/D3D8/D3D9).
"""

import os
import sys
from typing import Dict, Any, List

try:
    import winreg
except ImportError:
    winreg = None


class WindowsDeviceInspector:
    """
    Audits graphics adapters, driver releases, and DirectX subsystem capabilities
    to identify hardware incompatibility and graphics initialization crashes.
    """

    @classmethod
    def get_graphics_adapters(cls) -> List[Dict[str, Any]]:
        """
        Enumerates physical and virtual display adapters from the Windows device class registry:
        GUID {4d36e968-e325-11ce-bfc1-08002be10318}
        """
        if not winreg:
            return []

        adapters = []
        base_path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path, 0, winreg.KEY_READ) as class_key:
                idx = 0
                while True:
                    try:
                        sub_name = winreg.EnumKey(class_key, idx)
                        idx += 1
                        if not sub_name.isdigit():
                            continue
                        sub_path = f"{base_path}\\{sub_name}"
                        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, sub_path, 0, winreg.KEY_READ) as dev_key:
                            adapter_info: Dict[str, Any] = {"device_index": sub_name}
                            for prop in ("DriverDesc", "DriverVersion", "ProviderName", "DriverDate", "MatchingDeviceId"):
                                try:
                                    val, _ = winreg.QueryValueEx(dev_key, prop)
                                    adapter_info[prop.lower()] = val
                                except FileNotFoundError:
                                    pass
                            if "driverdesc" in adapter_info:
                                adapters.append(adapter_info)
                    except OSError:
                        break
        except Exception:
            pass
        return adapters

    @classmethod
    def audit_directx_runtimes(cls) -> Dict[str, Any]:
        """
        Checks presence of modern and legacy DirectX dynamic libraries in System32 / SysWOW64:
        - Legacy: ddraw.dll (DirectDraw), d3d8.dll (Direct3D 8), d3d9.dll (Direct3D 9), dsound.dll (DirectSound)
        - Modern: d3d11.dll, d3d12.dll, dxgi.dll
        """
        windir = os.environ.get("WINDIR", r"C:\Windows")
        sys32 = os.path.join(windir, "System32")
        syswow64 = os.path.join(windir, "SysWOW64")

        runtimes = {
            "legacy_directdraw": {
                "dll": "ddraw.dll",
                "x64_present": os.path.isfile(os.path.join(sys32, "ddraw.dll")),
                "x86_present": os.path.isfile(os.path.join(syswow64, "ddraw.dll")) if os.path.exists(syswow64) else os.path.isfile(os.path.join(sys32, "ddraw.dll"))
            },
            "legacy_direct3d8": {
                "dll": "d3d8.dll",
                "x64_present": os.path.isfile(os.path.join(sys32, "d3d8.dll")),
                "x86_present": os.path.isfile(os.path.join(syswow64, "d3d8.dll")) if os.path.exists(syswow64) else os.path.isfile(os.path.join(sys32, "d3d8.dll"))
            },
            "legacy_direct3d9": {
                "dll": "d3d9.dll",
                "x64_present": os.path.isfile(os.path.join(sys32, "d3d9.dll")),
                "x86_present": os.path.isfile(os.path.join(syswow64, "d3d9.dll")) if os.path.exists(syswow64) else os.path.isfile(os.path.join(sys32, "d3d9.dll"))
            },
            "legacy_directsound": {
                "dll": "dsound.dll",
                "x64_present": os.path.isfile(os.path.join(sys32, "dsound.dll")),
                "x86_present": os.path.isfile(os.path.join(syswow64, "dsound.dll")) if os.path.exists(syswow64) else os.path.isfile(os.path.join(sys32, "dsound.dll"))
            },
            "modern_direct3d11": {
                "dll": "d3d11.dll",
                "x64_present": os.path.isfile(os.path.join(sys32, "d3d11.dll")),
                "x86_present": os.path.isfile(os.path.join(syswow64, "d3d11.dll")) if os.path.exists(syswow64) else True
            },
            "modern_direct3d12": {
                "dll": "d3d12.dll",
                "x64_present": os.path.isfile(os.path.join(sys32, "d3d12.dll")),
                "x86_present": os.path.isfile(os.path.join(syswow64, "d3d12.dll")) if os.path.exists(syswow64) else True
            }
        }

        # Registry version string if available
        dx_reg_ver = None
        if winreg:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\DirectX", 0, winreg.KEY_READ) as k:
                    dx_reg_ver, _ = winreg.QueryValueEx(k, "Version")
            except Exception:
                pass

        return {
            "registry_version": dx_reg_ver,
            "subsystems": runtimes
        }

    @classmethod
    def _audit_linux(cls) -> Dict[str, Any]:
        """Linux graphics audit from sysfs DRM/PCI. DirectX does not exist here;
        the Linux graphics stack libraries are reported instead, by name."""
        adapters = []
        inaccessible = 0
        # PCI display-class devices (class 0x03xxxx)
        pci_root = "/sys/bus/pci/devices"
        try:
            pci_entries = sorted(os.listdir(pci_root))
        except OSError:
            pci_entries = []
            inaccessible += 1
        for entry in pci_entries:
            base = os.path.join(pci_root, entry)
            try:
                with open(os.path.join(base, "class"), encoding="utf-8") as fh:
                    class_code = int(fh.read().strip(), 16)
            except (OSError, ValueError):
                inaccessible += 1
                continue
            if (class_code >> 16) != 0x03:
                continue
            def _read(name):
                try:
                    with open(os.path.join(base, name), encoding="utf-8") as fh:
                        return fh.read().strip()
                except OSError:
                    return None
            driver = None
            try:
                driver = os.path.basename(os.readlink(os.path.join(base, "driver")))
            except OSError:
                pass
            adapters.append({
                "device_index": entry,
                "driverdesc": f"PCI display device {_read('vendor')}:{_read('device')}",
                "vendor_id": _read("vendor"),
                "device_id": _read("device"),
                "pci_class": hex(class_code),
                "driver": driver,
                "sysfs_path": base,
            })
        # DRM cards
        drm_cards = []
        try:
            drm_cards = sorted(e for e in os.listdir("/sys/class/drm")
                               if e.startswith("card") and "-" not in e)
        except OSError:
            inaccessible += 1
        lib_dirs = ("/usr/lib/x86_64-linux-gnu", "/usr/lib64", "/usr/lib",
                    "/lib/x86_64-linux-gnu")
        def _lib(name):
            return any(os.path.isfile(os.path.join(d, name)) for d in lib_dirs)
        return {
            "status": "success",
            "platform": sys.platform,
            "audit_method": "LINUX_SYSFS_DRM_AND_PCI",
            "graphics_adapters": adapters,
            "drm_cards": drm_cards,
            "inaccessible_count": inaccessible,
            "directx_runtimes": {
                "status": "not_applicable",
                "reason": "DirectX is a Windows subsystem; Linux graphics stack reported instead.",
                "registry_version": None,
                "subsystems": {},
            },
            "linux_graphics_stack": {
                "vulkan_loader_present": _lib("libvulkan.so.1"),
                "opengl_present": _lib("libGL.so.1"),
                "egl_present": _lib("libEGL.so.1"),
                "gbm_present": _lib("libgbm.so.1"),
            },
        }

    @classmethod
    def audit(cls) -> Dict[str, Any]:
        """Runs complete graphics and hardware subsystem diagnosis."""
        if sys.platform.startswith("linux"):
            return cls._audit_linux()
        if sys.platform != "win32":
            return {
                "status": "not_applicable",
                "platform": sys.platform,
                "reason": "WindowsDeviceInspector requires a Windows host system."
            }
        return {
            "status": "success",
            "graphics_adapters": cls.get_graphics_adapters(),
            "directx_runtimes": cls.audit_directx_runtimes()
        }
