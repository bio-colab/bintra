# -*- coding: utf-8 -*-
"""
Windows Safe DLL Search Order & Dependency Resolver.
Emulates Windows loader DLL resolution, WOW64 filesystem redirection,
KnownDLLs registry evaluation, API-Set virtual routing, and cross-checks imports
against disk DLL export tables.
"""

import os
import sys
import re
import glob
import shutil
import struct
import subprocess
from typing import Dict, Any, List, Optional, Set

try:
    import winreg
except ImportError:
    winreg = None

# Import PE inspector from parent binary engine
sys_path_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if sys_path_dir not in sys.path:
    sys.path.insert(0, sys_path_dir)

def _inspector():
    # Lazy: only dependency resolution needs the inspector; binary_inspector
    # is stdlib-only at import (no numpy/capstone/matcher), keep host audits lean.
    from binary_inspector import BinaryFormatInspector
    return BinaryFormatInspector


class WindowsDependencyResolver:
    """
    Simulates the Windows OS loader dynamic linking mechanism (SafeDllSearchMode)
    to diagnose missing DLLs, architecture mismatches (x86 vs x64), unexported APIs,
    and KnownDLLs priority.
    """

    KNOWN_API_SET_FORWARDERS = {
        "api-ms-win-core-": "kernelbase.dll",
        "api-ms-win-crt-": "ucrtbase.dll",
        "api-ms-win-security-": "kernelbase.dll",
        "api-ms-win-service-": "sechost.dll",
        "api-ms-win-eventing-": "kernelbase.dll",
        "api-ms-win-power-": "powrprof.dll",
        "api-ms-win-shcore-": "shcore.dll",
        "api-ms-win-shell-": "shell32.dll",
        "api-ms-win-devices-": "cfgmgr32.dll",
        "api-ms-win-dx-": "d3d11.dll",
        "ext-ms-win-gdi-": "gdi32.dll",
        "ext-ms-win-ntuser-": "user32.dll",
        "ext-ms-win-rtcore-": "user32.dll",
        "ext-ms-win-kernel32-": "kernel32.dll",
        "ext-ms-win-advapi32-": "advapi32.dll",
        "ext-ms-win-ole32-": "ole32.dll",
        "ext-ms-win-com-": "combase.dll",
    }

    SXS_ASSEMBLY_MAP = {
        "comctl32.dll": "microsoft.windows.common-controls",
        "gdiplus.dll": "microsoft.windows.gdiplus",
        "msvcr90.dll": "microsoft.vc90.crt",
        "msvcp90.dll": "microsoft.vc90.crt",
        "msvcm90.dll": "microsoft.vc90.crt",
        "msvcr80.dll": "microsoft.vc80.crt",
        "msvcp80.dll": "microsoft.vc80.crt"
    }

    @classmethod
    def get_known_dlls(cls) -> Set[str]:
        """
        Retrieves the Windows KnownDLLs list from the registry:
        HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\KnownDLLs
        Windows loader always loads KnownDLLs from System32/SysWOW64, bypassing the application directory.
        """
        if not winreg:
            return set()
        known = set()
        path = r"SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ) as k:
                idx = 0
                while True:
                    try:
                        _, val_data, _ = winreg.EnumValue(k, idx)
                        idx += 1
                        if isinstance(val_data, str) and val_data.lower().endswith(".dll"):
                            known.add(val_data.lower())
                    except OSError:
                        break
        except Exception:
            pass
        return known

    @classmethod
    def get_search_directories(
        cls,
        binary_path: str,
        is_32bit_on_64bit: bool = False,
        app_dir: Optional[str] = None
    ) -> List[str]:
        """
        Builds the ordered list of directories searched by the Windows dynamic loader
        under SafeDllSearchMode (enabled by default on all modern Windows versions).
        """
        target_dir = os.path.dirname(os.path.abspath(binary_path))
        windir = os.environ.get("WINDIR", r"C:\Windows")
        system_root = os.environ.get("SystemRoot", windir)

        # Handle WOW64 Redirection for 32-bit binaries running on 64-bit Windows
        if is_32bit_on_64bit:
            sys_dir = os.path.join(system_root, "SysWOW64")
            if not os.path.exists(sys_dir):
                sys_dir = os.path.join(system_root, "System32")
        else:
            sys_dir = os.path.join(system_root, "System32")

        sys16_dir = os.path.join(system_root, "System")

        search_dirs: List[str] = []

        # 1. Primary loader host directory (app_dir override or auto-discovered host executable directory)
        effective_app_dir = app_dir
        if not effective_app_dir:
            cand_parent = os.path.dirname(target_dir)
            cand_root = os.path.dirname(cand_parent)
            p_name = os.path.basename(cand_parent).lower()
            if p_name in ("obs-plugins", "plugins"):
                sub = os.path.basename(target_dir)
                sibling_bin = os.path.join(cand_root, "bin", sub)
                if os.path.isdir(sibling_bin):
                    effective_app_dir = sibling_bin
            elif p_name == "core" or os.path.basename(os.path.dirname(cand_parent)).lower() == "core":
                # OBS 33 modular structure: OBS_ROOT\core\<plugin>\<plugin>.dll or OBS_ROOT\core\<plugin>\data\<sub.dll>
                app_root = cand_root if p_name == "core" else os.path.dirname(cand_root)
                for b_cand in (
                    os.path.join(app_root, "bin", "64bit"),
                    os.path.join(app_root, "bin", "32bit"),
                    os.path.join(app_root, "bin"),
                ):
                    if os.path.isdir(b_cand):
                        effective_app_dir = b_cand
                        break

        if effective_app_dir:
            can_app = os.path.abspath(effective_app_dir)
            if can_app not in search_dirs:
                search_dirs.append(can_app)

        # 2. Binary target directory
        if target_dir not in search_dirs:
            search_dirs.append(target_dir)

        search_dirs.extend([
            sys_dir,
            sys16_dir,
            system_root,
            os.getcwd()
        ])

        # Append PATH environment variable entries
        path_env = os.environ.get("PATH", "")
        for p in path_env.split(os.pathsep):
            p_clean = p.strip().strip('"')
            if p_clean and os.path.isdir(p_clean) and p_clean not in search_dirs:
                search_dirs.append(p_clean)

        return search_dirs

    @classmethod
    def is_api_set(cls, dll_name: str) -> bool:
        """Determines if a DLL reference is a virtual MinWin API-Set contract."""
        lower = dll_name.lower()
        return lower.startswith("api-ms-win-") or lower.startswith("ext-ms-win-")

    @classmethod
    def resolve_api_set(cls, dll_name: str) -> Dict[str, Any]:
        """
        Maps virtual API-Set contract to the implementing system library, returning
        explicit epistemic provenance metadata distinguishing verified prefix matches
        from default fallbacks.
        """
        lower = dll_name.lower()
        for prefix, target in cls.KNOWN_API_SET_FORWARDERS.items():
            if lower.startswith(prefix):
                return {
                    "api_set": dll_name,
                    "target_dll": target,
                    "is_heuristic": True,
                    "resolution_method": "CANONICAL_FORWARDER_PREFIX_MAP",
                    "matched_prefix": prefix,
                    "disclaimer": (
                        "Approximated via canonical API-Set forwarder schema table; "
                        "not dynamically parsed from live Windows PEB ApiSetMap schema."
                    ),
                }
        return {
            "api_set": dll_name,
            "target_dll": "kernelbase.dll",
            "is_heuristic": True,
            "resolution_method": "DEFAULT_FALLBACK",
            "matched_prefix": None,
            "disclaimer": (
                "Unrecognized API-Set contract; defaulted to kernelbase.dll. "
                "Empirical approximation."
            ),
        }

    @classmethod
    def resolve_api_set_target(cls, dll_name: str) -> str:
        """Backwards-compatible string target resolver."""
        return cls.resolve_api_set(dll_name)["target_dll"]

    @classmethod
    def locate_dll(cls, dll_name: str, search_dirs: List[str]) -> Optional[str]:
        """Searches for a DLL by name through the ordered directory hierarchy."""
        for d in search_dirs:
            candidate = os.path.join(d, dll_name)
            if os.path.isfile(candidate):
                return candidate
            # Case-insensitive scan for Windows filesystems
            try:
                for entry in os.listdir(d):
                    if entry.lower() == dll_name.lower():
                        return os.path.join(d, entry)
            except OSError:
                continue
        return None

    @classmethod
    def extract_manifest_text(cls, binary_path: str) -> str:
        """
        Extracts application manifest XML text from an external .manifest file or
        by scanning embedded resource data in the PE binary.
        """
        if not binary_path:
            return ""
        # 1. External manifest file (e.g., target.exe.manifest)
        ext_manifest = binary_path + ".manifest"
        if os.path.isfile(ext_manifest):
            try:
                with open(ext_manifest, "r", encoding="utf-8", errors="ignore") as f:
                    return f.read()
            except Exception:
                pass

        # 2. Embedded manifest inside PE file
        if os.path.isfile(binary_path):
            try:
                with open(binary_path, "rb") as f:
                    # Read up to first 25MB (covers headers and resources of almost all PEs)
                    data = f.read(25 * 1024 * 1024)
                # Look for <assembly ... </assembly>
                m = re.search(rb"(<assembly\b[\s\S]*?</assembly>)", data)
                if m:
                    return m.group(1).decode("utf-8", errors="ignore")
                # Fallback: look for dependentAssembly blocks
                m = re.search(rb"(<dependentAssembly[\s\S]*?</dependentAssembly>)", data)
                if m:
                    return m.group(1).decode("utf-8", errors="ignore")
            except Exception:
                pass
        return ""

    @classmethod
    def resolve_sxs_dll(
        cls,
        dll_name: str,
        binary_path: str = "",
        is_64bit: bool = True,
        manifest_text: Optional[str] = None
    ) -> Optional[str]:
        r"""
        Resolves a Side-by-Side (SxS) assembly DLL from C:\Windows\WinSxS based on
        application manifest declarations, exact assemblyIdentity attributes
        (name, version, publicKeyToken, processorArchitecture), and architecture.
        """
        dll_lower = dll_name.lower()
        assembly_name = cls.SXS_ASSEMBLY_MAP.get(dll_lower)
        if not assembly_name:
            return None

        if manifest_text is None:
            manifest_text = cls.extract_manifest_text(binary_path) if binary_path else ""

        lower_manifest = manifest_text.lower() if manifest_text else ""

        # For common-controls: if a manifest is present but does not declare Common-Controls v6,
        # the Windows loader intentionally loads the legacy v5.82 DLL from System32.
        if assembly_name == "microsoft.windows.common-controls":
            if manifest_text and "microsoft.windows.common-controls" not in lower_manifest:
                return None

        # Extract precise assembly identity attributes from manifest
        req_token = None
        req_ver_major = None
        if manifest_text:
            m = re.search(
                rf'<assemblyIdentity\b[^>]*\bname=["\'](?:[^"\']*\.)?{re.escape(assembly_name.split(".")[-1])}["\'][^>]*>',
                manifest_text,
                re.IGNORECASE
            )
            if not m:
                m = re.search(
                    rf'<assemblyIdentity\b[^>]*\bname=["\']{re.escape(assembly_name)}["\'][^>]*>',
                    manifest_text,
                    re.IGNORECASE
                )
            if m:
                tag = m.group(0)
                tok_m = re.search(r'publicKeyToken=["\']([a-fA-F0-9]+)["\']', tag)
                if tok_m:
                    req_token = tok_m.group(1).lower()
                ver_m = re.search(r'version=["\']([0-9]+(?:\.[0-9]+)*)["\']', tag)
                if ver_m:
                    req_ver_major = ver_m.group(1).split(".")[0]

        arch_prefix = "amd64" if is_64bit else "x86"
        winsxs_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "WinSxS")
        if not os.path.isdir(winsxs_dir):
            return None

        pattern = os.path.join(winsxs_dir, f"{arch_prefix}_{assembly_name}_*")
        candidates = glob.glob(pattern)
        if not candidates and not is_64bit:
            candidates = glob.glob(os.path.join(winsxs_dir, f"wow64_{assembly_name}_*"))

        if not candidates:
            return None

        # Filter by publicKeyToken from manifest if present
        if req_token:
            token_cands = [c for c in candidates if req_token in os.path.basename(c).lower()]
            if token_cands:
                candidates = token_cands

        # Filter by requested major version (e.g. 6.0)
        if req_ver_major:
            ver_cands = [c for c in candidates if f"_{req_ver_major}." in os.path.basename(c)]
            if ver_cands:
                candidates = ver_cands
        elif assembly_name == "microsoft.windows.common-controls" and ("6.0" in lower_manifest):
            v6_cands = [c for c in candidates if "_6.0." in os.path.basename(c)]
            if v6_cands:
                candidates = v6_cands

        # Highest version candidate first
        candidates.sort(reverse=True)
        for cand in candidates:
            target = os.path.join(cand, dll_name)
            if os.path.isfile(target):
                return target
            try:
                for entry in os.listdir(cand):
                    if entry.lower() == dll_lower:
                        return os.path.join(cand, entry)
            except OSError:
                pass

        return None

    @classmethod
    def _audit_module_map(
        cls,
        modules_map: Dict[str, List[str]],
        binary_path: str,
        is_binary_64: bool,
        search_dirs: List[str],
        known_dlls: Set[str],
        manifest_text: str,
        app_dirs_to_skip: Set[str],
        is_delay_load: bool = False,
    ) -> Dict[str, Any]:
        """Resolves a DLL import dictionary (static IAT or delay-load) against WinSxS, KnownDLLs, and search paths."""
        resolved_modules = []
        missing_modules = []
        architecture_mismatches = []
        missing_exports = []

        for dll_name, imported_funcs in modules_map.items():
            is_virtual_api_set = cls.is_api_set(dll_name)
            is_known = dll_name.lower() in known_dlls
            search_name = cls.resolve_api_set_target(dll_name) if is_virtual_api_set else dll_name

            # 1. Check Side-by-Side (SxS) assembly context first (e.g. COMCTL32 v6, GDI+, CRT)
            sxs_path = cls.resolve_sxs_dll(
                search_name,
                binary_path=binary_path,
                is_64bit=is_binary_64,
                manifest_text=manifest_text
            )
            is_sxs = sxs_path is not None

            if sxs_path:
                located_path = sxs_path
            else:
                # KnownDLLs are loaded directly from system directory, bypassing all application directories
                effective_search_dirs = (
                    [d for d in search_dirs if os.path.abspath(d) not in app_dirs_to_skip]
                    if is_known
                    else search_dirs
                )
                located_path = cls.locate_dll(search_name, effective_search_dirs)

            if not located_path:
                missing_modules.append({
                    "imported_name": dll_name,
                    "resolved_as": search_name,
                    "is_api_set": is_virtual_api_set,
                    "is_known_dll": is_known,
                    "is_sxs_assembly": False,
                    "is_delay_load": is_delay_load,
                    "functions_count": len(imported_funcs),
                    "functions_preview": imported_funcs[:5]
                })
                continue

            # Verify DLL architecture and exported symbols
            try:
                dll_pe = _inspector().inspect(located_path)
                dll_is_64 = dll_pe.get("pe_type", "").startswith("PE32+")
                if dll_pe.get("format") == "PE" and dll_is_64 != is_binary_64:
                    architecture_mismatches.append({
                        "dll_name": dll_name,
                        "located_path": located_path,
                        "is_delay_load": is_delay_load,
                        "binary_arch": "PE32+ (64-bit)" if is_binary_64 else "PE32 (32-bit)",
                        "dll_arch": "PE32+ (64-bit)" if dll_is_64 else "PE32 (32-bit)"
                    })

                if dll_pe.get("format") == "PE" and not is_virtual_api_set:
                    exported_list = dll_pe.get("exports", {}).get("functions", [])
                    exported_names: Set[str] = {e["name"] for e in exported_list if e.get("name")}
                    exported_ordinals: Set[int] = {e["ordinal"] for e in exported_list if e.get("ordinal") is not None}

                    for fn in imported_funcs:
                        if fn.startswith("Ordinal_"):
                            try:
                                ord_num = int(fn.split("_")[1])
                                if ord_num not in exported_ordinals:
                                    missing_exports.append({
                                        "dll_name": dll_name,
                                        "located_path": located_path,
                                        "is_delay_load": is_delay_load,
                                        "missing_symbol": fn
                                    })
                            except (IndexError, ValueError):
                                pass
                        else:
                            if fn and fn not in exported_names:
                                missing_exports.append({
                                    "dll_name": dll_name,
                                    "located_path": located_path,
                                    "is_delay_load": is_delay_load,
                                    "missing_symbol": fn
                                })

            except Exception:
                pass

            resolved_modules.append({
                "imported_name": dll_name,
                "is_api_set": is_virtual_api_set,
                "is_known_dll": is_known,
                "is_sxs_assembly": is_sxs,
                "is_delay_load": is_delay_load,
                "located_path": located_path,
                "imported_functions_count": len(imported_funcs)
            })

        return {
            "resolved": resolved_modules,
            "missing": missing_modules,
            "architecture_mismatches": architecture_mismatches,
            "missing_exports": missing_exports,
        }

    @classmethod
    def audit_dependencies(
        cls,
        binary_path: str,
        custom_imports: Optional[Dict[str, List[str]]] = None,
        app_dir: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Performs static heuristic verification of an executable's static and delay-load imports
        against host Windows DLLs.
        Detects:
        - Missing libraries (DLL_NOT_FOUND / 0xC0000135).
        - Architecture mismatch (attempting to load x64 DLL in x86 binary or vice-versa).
        - Missing exported procedures (PROCEDURE_NOT_FOUND / 0xC0000139).
        - KnownDLLs priority enforcement.
        """
        if sys.platform != "win32":
            if sys.platform.startswith("linux"):
                return cls._audit_dependencies_linux(binary_path, custom_imports, app_dir)
            return {
                "status": "not_applicable",
                "platform": sys.platform,
                "reason": "WindowsDependencyResolver requires a Windows host system."
            }

        if custom_imports is None and not os.path.isfile(binary_path):
            return {
                "status": "error",
                "error": f"File not found: {binary_path}"
            }

        pe_info = _inspector().inspect(binary_path) if os.path.isfile(binary_path) else {}
        if custom_imports is None and pe_info.get("format") != "PE":
            return {
                "status": "error",
                "error": "Target file is not a valid Portable Executable (PE)."
            }

        is_binary_64 = pe_info.get("pe_type", "").startswith("PE32+") if pe_info else False
        host_is_64 = (os.environ.get("PROCESSOR_ARCHITECTURE", "").upper() in ("AMD64", "ARM64") or
                      os.environ.get("PROCESSOR_ARCHITEW6432", "").upper() in ("AMD64", "ARM64"))
        is_32bit_on_64bit = (not is_binary_64) and host_is_64

        search_dirs = cls.get_search_directories(
            binary_path,
            is_32bit_on_64bit=is_32bit_on_64bit,
            app_dir=app_dir
        )
        imports = custom_imports if custom_imports is not None else pe_info.get("imports", {}).get("modules", {})
        delay_imports = {} if custom_imports is not None else (pe_info.get("delay_imports", {}) or {}).get("modules", {})
        known_dlls = cls.get_known_dlls()
        manifest_text = cls.extract_manifest_text(binary_path) if os.path.isfile(binary_path) else ""
        app_dirs_to_skip = {
            os.path.abspath(d)
            for d in (app_dir, os.path.dirname(os.path.abspath(binary_path)))
            if d
        }

        static_res = cls._audit_module_map(
            imports,
            binary_path=binary_path,
            is_binary_64=is_binary_64,
            search_dirs=search_dirs,
            known_dlls=known_dlls,
            manifest_text=manifest_text,
            app_dirs_to_skip=app_dirs_to_skip,
            is_delay_load=False,
        )
        delay_res = cls._audit_module_map(
            delay_imports,
            binary_path=binary_path,
            is_binary_64=is_binary_64,
            search_dirs=search_dirs,
            known_dlls=known_dlls,
            manifest_text=manifest_text,
            app_dirs_to_skip=app_dirs_to_skip,
            is_delay_load=True,
        ) if delay_imports else {
            "resolved": [], "missing": [], "architecture_mismatches": [], "missing_exports": []
        }

        resolved_modules = static_res["resolved"]
        missing_modules = static_res["missing"]
        architecture_mismatches = static_res["architecture_mismatches"]
        missing_exports = static_res["missing_exports"]

        has_critical_failure = (len(missing_modules) > 0 or len(architecture_mismatches) > 0 or len(missing_exports) > 0)
        has_delay_failure = (
            len(delay_res["missing"]) > 0
            or len(delay_res["architecture_mismatches"]) > 0
            or len(delay_res["missing_exports"]) > 0
        )
        verdict = "HEALTHY" if not has_critical_failure else "DEPENDENCY_INTEGRITY_FAILURE"
        managed = None
        if custom_imports is None and (pe_info.get("clr_metadata") or {}).get("is_dotnet"):
            from .managed_dependencies import audit_managed
            managed = audit_managed(binary_path, pe_info, app_dir)
            if not has_critical_failure:
                verdict = "MANAGED_BINDING_UNVERIFIED"
                if any(r["state"] == "architecture_mismatch" for r in managed["references"]):
                    verdict = "LOCAL_MANAGED_ARCHITECTURE_MISMATCH"
        delay_verdict = (
            "NO_DELAY_IMPORTS"
            if not delay_imports
            else ("DELAY_DEPENDENCY_ISSUES_DETECTED" if has_delay_failure else "HEALTHY")
        )

        return {
            "status": "success",
            "audit_scope": "STATIC_HEURISTIC_AUDIT",
            "binary_path": binary_path,
            "binary_architecture": "PE32+ (64-bit)" if is_binary_64 else "PE32 (32-bit)",
            "loader_mode": "WOW64 (32-on-64)" if is_32bit_on_64bit else "Native",
            "known_dlls_enforced": len(known_dlls),
            "verdict": verdict,
            **({"managed": managed} if managed is not None else {}),
            "delay_dependency_health": delay_verdict,
            "total_imported_dlls": len(imports),
            "resolved_dlls_count": len(resolved_modules),
            "missing_dlls_count": len(missing_modules),
            "architecture_mismatches_count": len(architecture_mismatches),
            "missing_exports_count": len(missing_exports),
            "sxs_assemblies_count": sum(1 for m in resolved_modules if m.get("is_sxs_assembly", False)),
            "delay_imported_dlls_count": len(delay_imports),
            "resolved_delay_dlls_count": len(delay_res["resolved"]),
            "missing_delay_dlls_count": len(delay_res["missing"]),
            "resolved_dlls": resolved_modules,
            "missing_dlls": missing_modules,
            "architecture_mismatches": architecture_mismatches,
            "missing_exports": missing_exports,
            "resolved_delay_dlls": delay_res["resolved"],
            "missing_delay_dlls": delay_res["missing"],
            "delay_architecture_mismatches": delay_res["architecture_mismatches"],
            "delay_missing_exports": delay_res["missing_exports"],
            "search_directories": search_dirs[:8]
        }

    # ------------------------------------------------------------------
    # Linux ELF path. Honest equivalent of the Windows loader audit:
    # DT_NEEDED entries resolved in glibc search order. This is not the
    # Windows loader and reports itself as such.
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_elf_dynamic(path: str) -> Optional[Dict[str, Any]]:
        """Parse ELF header + PT_DYNAMIC. Returns None for non-ELF files.

        Cycle 3: incompleteness is declared in parse_warnings. A phdr
        table / PT_DYNAMIC / DT_NEEDED string that cannot be read must
        never collapse into "no dependencies, HEALTHY" -- that verdict
        is reserved for a fully read table (a genuinely static ELF has
        e_phnum entries read cleanly and no PT_DYNAMIC)."""
        try:
            with open(path, "rb") as fh:
                data = fh.read(64 * 1024 * 1024)
        except OSError:
            return None
        if len(data) < 64 or data[:4] != b"\x7fELF":
            return None
        ei_class, ei_data = data[4], data[5]
        if ei_class not in (1, 2) or ei_data not in (1, 2):
            return None
        is64 = ei_class == 2
        en = "<" if ei_data == 1 else ">"
        warnings: List[str] = []
        try:
            e_machine = struct.unpack_from(en + "H", data, 18)[0]
            if is64:
                e_phoff = struct.unpack_from(en + "Q", data, 32)[0]
                e_shoff = struct.unpack_from(en + "Q", data, 40)[0]
                e_phentsize = struct.unpack_from(en + "H", data, 54)[0]
                e_phnum = struct.unpack_from(en + "H", data, 56)[0]
            else:
                e_phoff = struct.unpack_from(en + "I", data, 28)[0]
                e_shoff = struct.unpack_from(en + "I", data, 32)[0]
                e_phentsize = struct.unpack_from(en + "H", data, 42)[0]
                e_phnum = struct.unpack_from(en + "H", data, 44)[0]
            if e_phnum == 0xFFFF:  # PN_XNUM: real count in sh_info of shdr 0
                info_off = e_shoff + (44 if is64 else 28)
                if e_shoff and info_off + 4 <= len(data):
                    e_phnum = struct.unpack_from(en + "I", data, info_off)[0]
                else:
                    e_phnum = 0
                if e_phnum == 0 and e_phoff:
                    warnings.append(
                        "extended program header count resolves to 0 "
                        "but e_phoff is nonzero; dependencies unreadable")
            phdr_min = 56 if is64 else 32
            if e_phnum and e_phentsize < phdr_min:
                warnings.append(
                    f"program header entry size {e_phentsize} too small")
            if e_phnum > 256:
                warnings.append(
                    f"program header count {e_phnum} exceeds cap 256")
            loads, dynamic = [], None
            parsed_phdrs = 0
            for i in range(min(e_phnum, 256)):
                off = e_phoff + i * e_phentsize
                if e_phentsize < phdr_min or off + phdr_min > len(data):
                    break
                p_type = struct.unpack_from(en + "I", data, off)[0]
                if is64:
                    p_offset, p_vaddr = struct.unpack_from(en + "QQ", data, off + 8)
                    p_filesz = struct.unpack_from(en + "Q", data, off + 32)[0]
                else:
                    p_offset, p_vaddr = struct.unpack_from(en + "II", data, off + 4)
                    p_filesz = struct.unpack_from(en + "I", data, off + 16)[0]
                parsed_phdrs += 1
                if p_type == 1:  # PT_LOAD
                    loads.append((p_vaddr, p_offset, p_filesz))
                elif p_type == 2:  # PT_DYNAMIC
                    dynamic = (p_offset, p_filesz)
            if parsed_phdrs < min(e_phnum, 256):
                warnings.append(
                    f"program header table truncated: parsed "
                    f"{parsed_phdrs} of {e_phnum} declared headers")

            def v2o(vaddr):
                for va, off, sz in loads:
                    if va <= vaddr < va + sz:
                        return off + (vaddr - va)
                return vaddr if vaddr < len(data) else None

            needed_off, rpath_off, runpath_off, soname_off, strtab = [], None, None, None, None
            if dynamic:
                d_off, d_sz = dynamic
                ent = 16 if is64 else 8
                fmt = en + ("qQ" if is64 else "iI")
                if d_off + d_sz > len(data):
                    warnings.append(
                        "PT_DYNAMIC range exceeds file size; dynamic "
                        "entries truncated")
                readable = max(0, min(d_sz, len(data) - d_off)) // ent
                terminated = False
                for j in range(readable):
                    tag, val = struct.unpack_from(fmt, data, d_off + j * ent)
                    if tag == 0:
                        terminated = True
                        break
                    elif tag == 1:    # DT_NEEDED
                        needed_off.append(val)
                    elif tag == 14:   # DT_SONAME
                        soname_off = val
                    elif tag == 15:   # DT_RPATH
                        rpath_off = val
                    elif tag == 29:   # DT_RUNPATH
                        runpath_off = val
                    elif tag == 5:    # DT_STRTAB
                        strtab = v2o(val)
                if not terminated and readable < d_sz // ent:
                    warnings.append("dynamic entry table truncated")

            def dyn_str(off):
                if strtab is None or off is None:
                    return None
                start = strtab + off
                if start >= len(data):
                    return None
                end = data.find(b"\x00", start)
                if end < 0:
                    return None
                return data[start:end].decode("utf-8", "replace")

            needed = [dyn_str(o) for o in needed_off]
            unreadable = sum(1 for n in needed if not n)
            if unreadable:
                warnings.append(
                    f"{unreadable} DT_NEEDED entries unreadable "
                    "(dynamic string table missing or truncated)")
            machine_names = {3: "x86", 62: "x86-64", 40: "ARM", 183: "AArch64",
                             243: "RISC-V", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64"}
            return {
                "is_64": is64,
                "machine": machine_names.get(e_machine, f"machine_{e_machine}"),
                "needed": [n for n in needed if n],
                "rpath": dyn_str(rpath_off),
                "runpath": dyn_str(runpath_off),
                "soname": dyn_str(soname_off),
                "has_dynamic": dynamic is not None,
                "parse_warnings": warnings,
            }
        except (struct.error, IndexError, OverflowError):
            return None

    @staticmethod
    def _ld_cache_map() -> Dict[str, str]:
        """soname -> path from `ldconfig -p` (read-only, shell=False)."""
        exe = shutil.which("ldconfig") or ("/usr/sbin/ldconfig" if os.path.isfile("/usr/sbin/ldconfig") else None)
        if not exe:
            return {}
        try:
            res = subprocess.run([exe, "-p"], capture_output=True, text=True,
                                 timeout=15, shell=False)
        except (OSError, subprocess.TimeoutExpired):
            return {}
        cache: Dict[str, str] = {}
        for line in res.stdout.splitlines():
            m = re.match(r"\s*(\S+)\s+\([^)]*\)\s+=>\s+(\S+)", line)
            if m and m.group(1) not in cache:
                cache[m.group(1)] = m.group(2)
        return cache


    @staticmethod
    def _parse_pe_imports(binary_path):
        """Imported DLL names from a PE import directory, or None if not PE.
        Lets the Linux path audit a Windows binary's declared dependencies
        honestly: names are read from the file, resolution against a
        Windows system directory is not claimed.

        Cycle 3: incompleteness is declared in parse_warnings. A declared
        import directory that cannot be mapped/read must never collapse
        into "0 imports, HEALTHY"; that verdict requires either no import
        directory at all or a fully read descriptor chain."""
        try:
            with open(binary_path, "rb") as fh:
                data = fh.read(64 * 1024 * 1024)
        except OSError:
            return None
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        import struct as _st
        pe_off = _st.unpack_from("<I", data, 0x3C)[0]
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
            return None
        warnings: List[str] = []
        n_sections = _st.unpack_from("<H", data, pe_off + 6)[0]
        opt_size = _st.unpack_from("<H", data, pe_off + 20)[0]
        opt = pe_off + 24
        if opt + 2 > len(data):
            return {"is_64": False, "imports": [],
                    "parse_warnings": ["optional header truncated: "
                                       "magic unreadable"]}
        magic = _st.unpack_from("<H", data, opt)[0]
        if magic not in (0x10B, 0x20B):
            warnings.append(f"unknown optional header magic {magic:#x}")
        is64 = magic == 0x20B
        if opt_size and opt + opt_size > len(data):
            warnings.append(
                f"optional header truncated: declared {opt_size} bytes "
                f"at offset {opt}, file is {len(data)} bytes")
        dd_base = opt + (112 if is64 else 96)
        if dd_base + 16 > len(data):
            warnings.append("data directories truncated; import "
                            "directory unreadable")
            return {"is_64": is64, "imports": [],
                    "parse_warnings": warnings}
        import_rva, _import_size = _st.unpack_from("<II", data, dd_base + 8)
        if n_sections > 96:
            warnings.append(f"section count {n_sections} exceeds cap 96")
        sections = []
        sec_base = opt + opt_size
        for i in range(min(n_sections, 96)):
            off = sec_base + i * 40
            if off + 40 > len(data):
                break
            vsize, vaddr, raw_size, raw_ptr = _st.unpack_from("<IIII", data, off + 8)
            sections.append((vaddr, max(vsize, raw_size), raw_ptr))
        if len(sections) < min(n_sections, 96):
            warnings.append(
                f"section table truncated: parsed {len(sections)} of "
                f"{n_sections} declared sections")

        def rva_to_off(rva):
            for vaddr, span, raw_ptr in sections:
                if vaddr <= rva < vaddr + span:
                    return raw_ptr + (rva - vaddr)
            return None

        names = []
        if import_rva:
            desc = rva_to_off(import_rva)
            if desc is None:
                warnings.append(
                    f"import directory RVA {import_rva:#x} not mapped "
                    "by any parsed section; imports unreadable")
            while desc is not None:
                if desc + 20 > len(data):
                    warnings.append("import descriptor table truncated")
                    break
                _oft, _ts, _fwd, name_rva, _ft = _st.unpack_from("<IIIII", data, desc)
                if name_rva == 0:
                    break
                name_off = rva_to_off(name_rva)
                if name_off is None or name_off >= len(data):
                    warnings.append("import DLL name RVA not mapped; "
                                    "import list incomplete")
                    break
                end = data.find(b"\0", name_off)
                if end < 0:
                    warnings.append("import DLL name not NUL-terminated "
                                    "within file; import list incomplete")
                    break
                names.append(data[name_off:end].decode("ascii", "replace"))
                desc += 20
                if len(names) > 512:
                    warnings.append("import count exceeds cap 512")
                    break
        return {"is_64": is64, "imports": names,
                "parse_warnings": warnings}

    @classmethod
    def _audit_dependencies_linux(cls, binary_path, custom_imports=None, app_dir=None):
        if custom_imports is None and not os.path.isfile(binary_path):
            return {"status": "error", "platform": sys.platform,
                    "error": f"File not found: {binary_path}"}
        elf = cls._parse_elf_dynamic(binary_path) if os.path.isfile(binary_path) else None
        if custom_imports is None and elf is None:
            pe = cls._parse_pe_imports(binary_path) if os.path.isfile(binary_path) else None
            if pe is None:
                return {"status": "error", "platform": sys.platform,
                        "error": "Target file is not a valid ELF or PE binary."}
            origin = os.path.dirname(os.path.abspath(binary_path))
            resolved, missing = [], []
            for name in pe["imports"]:
                local = os.path.join(origin, name)
                if os.path.isfile(local):
                    resolved.append({"imported_name": name, "located_path": local,
                                     "resolved_via": "application_directory"})
                else:
                    missing.append({"imported_name": name,
                                    "note": "Windows system DLL; not resolvable on Linux, presence not claimed"})
            pe_warnings = pe.get("parse_warnings") or []
            return {
                "status": "partial_success" if pe_warnings else "success",
                "platform": sys.platform,
                "parse_warnings": pe_warnings,
                "audit_method": "LINUX_PE_IMPORT_TABLE",
                "audit_scope": "STATIC_HEURISTIC_AUDIT",
                "binary_path": binary_path,
                "binary_architecture": "PE32+ (64-bit)" if pe["is_64"] else "PE32 (32-bit)",
                "loader_mode": "PE import directory read on Linux; only application-directory DLLs resolved",
                "verdict": ("DEPENDENCIES_DECLARED_UNRESOLVED_ON_LINUX" if missing
                            else "DEPENDENCY_TABLE_UNREADABLE" if pe_warnings
                            else "HEALTHY"),
                "total_imported_dlls": len(pe["imports"]),
                "resolved_dlls_count": len(resolved),
                "missing_dlls_count": len(missing),
                "resolved_dlls": resolved, "missing_dlls": missing,
            }
        elf = elf or {"is_64": True, "machine": "unknown", "needed": [],
                      "rpath": None, "runpath": None, "soname": None,
                      "has_dynamic": False, "parse_warnings": []}
        elf_warnings = elf.get("parse_warnings") or []
        needed = list(custom_imports.keys()) if custom_imports is not None else elf["needed"]
        origin = os.path.dirname(os.path.abspath(binary_path)) if binary_path else ""

        def expand(dirs_value):
            out = []
            for d in (dirs_value or "").split(":"):
                d = d.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
                d = d.replace("${LIB}", "lib").replace("$LIB", "lib")
                if d:
                    out.append(d)
            return out

        # glibc order: DT_RPATH (only when no DT_RUNPATH), LD_LIBRARY_PATH,
        # DT_RUNPATH, ld.so cache, default trusted dirs.
        search_dirs: List[str] = []
        if elf["rpath"] and not elf["runpath"]:
            search_dirs += expand(elf["rpath"])
        search_dirs += expand(os.environ.get("LD_LIBRARY_PATH", ""))
        if elf["runpath"]:
            search_dirs += expand(elf["runpath"])
        if app_dir:
            search_dirs.insert(0, app_dir)
        cache = cls._ld_cache_map()
        default_dirs = ["/lib", "/usr/lib", "/lib64", "/usr/lib64",
                        "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
                        "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu"]

        resolved, missing, arch_mismatch = [], [], []
        for soname in needed:
            located, via = None, None
            if "/" in soname:
                if os.path.isfile(soname):
                    located, via = soname, "direct_path"
            else:
                for d in search_dirs:
                    cand = os.path.join(d, soname)
                    if os.path.isfile(cand):
                        located, via = cand, "search_path"
                        break
                if not located and soname in cache and os.path.isfile(cache[soname]):
                    located, via = cache[soname], "ld_so_cache"
                if not located:
                    for d in default_dirs:
                        cand = os.path.join(d, soname)
                        if os.path.isfile(cand):
                            located, via = cand, "default_dir"
                            break
            if not located:
                missing.append({"imported_name": soname, "resolved_as": soname,
                                "is_api_set": False, "is_known_dll": False,
                                "is_sxs_assembly": False, "is_delay_load": False,
                                "functions_count": 0, "functions_preview": []})
                continue
            dep_elf = cls._parse_elf_dynamic(located)
            # Same ELF class is not enough: an AArch64 libc beside an
            # x86-64 binary is ELF64 on both sides yet unloadable
            # (PR #4 Codex finding). Compare machine type too.
            if dep_elf and (dep_elf["is_64"] != elf["is_64"]
                            or dep_elf.get("machine") != elf.get("machine")):
                arch_mismatch.append({"dll_name": soname, "located_path": located,
                                      "is_delay_load": False,
                                      "binary_arch": f"{'ELF64' if elf['is_64'] else 'ELF32'} ({elf.get('machine')})",
                                      "dll_arch": f"{'ELF64' if dep_elf['is_64'] else 'ELF32'} ({dep_elf.get('machine')})"})
            resolved.append({"imported_name": soname, "is_api_set": False,
                             "is_known_dll": False, "is_sxs_assembly": False,
                             "is_delay_load": False, "located_path": located,
                             "resolved_via": via, "imported_functions_count": 0})

        if missing or arch_mismatch:
            verdict = "DEPENDENCY_INTEGRITY_FAILURE"
        elif elf_warnings and custom_imports is None:
            verdict = "DEPENDENCY_TABLE_UNREADABLE"
        else:
            verdict = "HEALTHY"
        return {
            "status": ("partial_success" if elf_warnings
                       and custom_imports is None else "success"),
            "parse_warnings": elf_warnings,
            "platform": sys.platform,
            "audit_method": "LINUX_ELF_DT_NEEDED",
            "audit_scope": "STATIC_HEURISTIC_AUDIT",
            "binary_path": binary_path,
            "binary_architecture": f"{'ELF64' if elf['is_64'] else 'ELF32'} ({elf['machine']})",
            "loader_mode": "glibc dynamic loader search order (RPATH/LD_LIBRARY_PATH/RUNPATH/cache/defaults)",
            "known_dlls_enforced": 0,
            "verdict": verdict,
            "delay_dependency_health": "NO_DELAY_IMPORTS",
            "total_imported_dlls": len(needed),
            "resolved_dlls_count": len(resolved),
            "missing_dlls_count": len(missing),
            "architecture_mismatches_count": len(arch_mismatch),
            "missing_exports_count": 0,
            "missing_exports_note": "Symbol-level export checking is not performed on the Linux path.",
            "sxs_assemblies_count": 0,
            "delay_imported_dlls_count": 0,
            "resolved_delay_dlls_count": 0,
            "missing_delay_dlls_count": 0,
            "resolved_dlls": resolved,
            "missing_dlls": missing,
            "architecture_mismatches": arch_mismatch,
            "missing_exports": [],
            "resolved_delay_dlls": [],
            "missing_delay_dlls": [],
            "delay_architecture_mismatches": [],
            "delay_missing_exports": [],
            "dt_rpath": elf["rpath"],
            "dt_runpath": elf["runpath"],
            "dt_soname": elf["soname"],
            "search_directories": search_dirs[:8],
        }
