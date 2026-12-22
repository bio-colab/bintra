# -*- coding: utf-8 -*-
"""
Immutable Command Catalog for Windows System Introspection.
Defines strict specifications, whitelisted parameters, build compatibility thresholds,
and schema metadata for read-only Windows commands.
"""

import os
import sys
from dataclasses import dataclass
from typing import Dict, Any, List, Optional, Tuple


@dataclass(frozen=True)
class CommandSpec:
    """Immutable contract specification for a read-only Windows command."""
    command_id: str
    binary_name: str
    fixed_arguments: Tuple[str, ...]
    allowed_flags: Tuple[str, ...]
    min_windows_build: int
    requires_admin: bool
    timeout_seconds: int
    parser_name: str
    output_schema: str
    description: str
    platform: str = "windows"
    # Linux only: kernel/systemd interface the command cannot work
    # without (cycle 4, ground-truthed on this VM: lsmod exists but
    # /proc/modules is absent, so driver_list claimed supported=true
    # while every execution failed). Presence of the binary alone is
    # not support.
    requires_path: Optional[str] = None


class CommandCatalog:
    """
    Catalog of verified read-only Windows diagnostic commands.
    Prevents arbitrary shell execution by ensuring only pre-approved
    commands and whitelisted argument combinations can be executed.
    """

    CATALOG: Dict[str, CommandSpec] = {
        "os_ver": CommandSpec(
            command_id="os_ver",
            binary_name="cmd.exe",
            fixed_arguments=("/c", "ver"),
            allowed_flags=(),
            min_windows_build=2600,  # Windows XP+
            requires_admin=False,
            timeout_seconds=5,
            parser_name="parse_ver",
            output_schema="windows.ver.v1",
            description="Query canonical kernel version string via cmd /c ver"
        ),
        "sys_info": CommandSpec(
            command_id="sys_info",
            binary_name="systeminfo.exe",
            fixed_arguments=("/fo", "csv"),
            allowed_flags=(),
            min_windows_build=2600,
            requires_admin=False,
            timeout_seconds=25,
            parser_name="parse_csv_records",
            output_schema="windows.systeminfo.v1",
            description="Query comprehensive host hardware, memory, and hotfix configuration"
        ),
        "whoami_privs": CommandSpec(
            command_id="whoami_privs",
            binary_name="whoami.exe",
            fixed_arguments=("/all", "/fo", "csv"),
            allowed_flags=(),
            min_windows_build=6000,  # Windows Vista+
            requires_admin=False,
            timeout_seconds=10,
            parser_name="parse_whoami_csv",
            output_schema="windows.whoami.v1",
            description="Query user SID, group memberships, and token privileges"
        ),
        "proc_list": CommandSpec(
            command_id="proc_list",
            binary_name="tasklist.exe",
            fixed_arguments=("/v", "/fo", "csv"),
            allowed_flags=("/svc",),
            min_windows_build=2600,
            requires_admin=False,
            timeout_seconds=15,
            parser_name="parse_csv_records",
            output_schema="windows.processes.v1",
            description="Enumerate active running processes, window titles, and memory usage"
        ),
        "service_list": CommandSpec(
            command_id="service_list",
            binary_name="sc.exe",
            fixed_arguments=("query", "type=", "service"),
            allowed_flags=("state=", "all", "inactive"),
            min_windows_build=2600,
            requires_admin=False,
            timeout_seconds=15,
            parser_name="parse_sc_query",
            output_schema="windows.services.v1",
            description="Enumerate Windows service instances, state, and win32 exit codes"
        ),
        "driver_list": CommandSpec(
            command_id="driver_list",
            binary_name="driverquery.exe",
            fixed_arguments=("/v", "/fo", "csv"),
            allowed_flags=(),
            min_windows_build=2600,
            requires_admin=False,
            timeout_seconds=20,
            parser_name="parse_csv_records",
            output_schema="windows.drivers.v1",
            description="Query installed kernel drivers, display names, link dates, and memory bases"
        ),
        "pnp_drivers": CommandSpec(
            command_id="pnp_drivers",
            binary_name="pnputil.exe",
            fixed_arguments=("/enum-drivers",),
            allowed_flags=(),
            min_windows_build=10240,  # Modern PnPUtil requires Win10+
            requires_admin=False,
            timeout_seconds=20,
            parser_name="parse_pnputil_drivers",
            output_schema="windows.pnputil.drivers.v1",
            description="Enumerate 3rd-party OEM published driver packages (INF)"
        ),
        "pnp_devices_problem": CommandSpec(
            command_id="pnp_devices_problem",
            binary_name="pnputil.exe",
            fixed_arguments=("/enum-devices", "/problem"),
            allowed_flags=(),
            min_windows_build=10240,
            requires_admin=False,
            timeout_seconds=20,
            parser_name="parse_pnputil_devices",
            output_schema="windows.pnputil.devices.v1",
            description="Enumerate Plug-and-Play devices reporting non-zero problem codes"
        ),
        "boot_cfg": CommandSpec(
            command_id="boot_cfg",
            binary_name="bcdedit.exe",
            fixed_arguments=("/enum", "{current}"),
            allowed_flags=(),
            min_windows_build=6000,
            requires_admin=True,
            timeout_seconds=10,
            parser_name="parse_key_value_blocks",
            output_schema="windows.bcdedit.v1",
            description="Query boot configuration data (TestSigning, NX/DEP policy, SafeBoot)"
        ),
        "power_cfg": CommandSpec(
            command_id="power_cfg",
            binary_name="powercfg.exe",
            fixed_arguments=("/query",),
            allowed_flags=(),
            min_windows_build=2600,
            requires_admin=False,
            timeout_seconds=10,
            parser_name="parse_key_value_blocks",
            output_schema="windows.powercfg.v1",
            description="Query active Windows power scheme and device power management settings"
        )
    }


    # Linux read-only equivalents, same whitelist discipline. Command IDs
    # match the Windows catalog where an honest equivalent exists; IDs
    # without one (boot_cfg, power_cfg, pnp_*) stay Windows-only and the
    # executor reports them unsupported on Linux.
    LINUX_CATALOG: Dict[str, CommandSpec] = {
        "os_ver": CommandSpec(
            command_id="os_ver", binary_name="uname", fixed_arguments=("-a",),
            allowed_flags=(), min_windows_build=0, requires_admin=False,
            timeout_seconds=5, parser_name="parse_raw_text",
            output_schema="linux.uname.v1",
            description="Query kernel and host identity via uname -a",
            platform="linux"),
        "sys_info": CommandSpec(
            command_id="sys_info", binary_name="uname", fixed_arguments=("-a",),
            allowed_flags=(), min_windows_build=0, requires_admin=False,
            timeout_seconds=10, parser_name="parse_raw_text",
            output_schema="linux.uname.v1",
            description="Host kernel identity via uname -a (no systeminfo equivalent)",
            platform="linux"),
        "whoami_privs": CommandSpec(
            command_id="whoami_privs", binary_name="id", fixed_arguments=(),
            allowed_flags=(), min_windows_build=0, requires_admin=False,
            timeout_seconds=5, parser_name="parse_raw_text",
            output_schema="linux.id.v1",
            description="Query user, groups and ids via id",
            platform="linux"),
        "proc_list": CommandSpec(
            command_id="proc_list", binary_name="ps",
            fixed_arguments=("-eo", "pid,ppid,user,%cpu,%mem,comm"),
            allowed_flags=(), min_windows_build=0, requires_admin=False,
            timeout_seconds=15, parser_name="parse_raw_text",
            output_schema="linux.ps.v1",
            description="Enumerate running processes via ps",
            platform="linux"),
        "service_list": CommandSpec(
            command_id="service_list", binary_name="systemctl",
            fixed_arguments=("list-units", "--type=service", "--no-pager", "--no-legend"),
            allowed_flags=("--all",), min_windows_build=0, requires_admin=False,
            timeout_seconds=15, parser_name="parse_raw_text",
            output_schema="linux.systemctl.units.v1",
            description="Enumerate systemd service units",
            platform="linux", requires_path="/run/systemd/system"),
        "driver_list": CommandSpec(
            command_id="driver_list", binary_name="lsmod", fixed_arguments=(),
            allowed_flags=(), min_windows_build=0, requires_admin=False,
            timeout_seconds=10, parser_name="parse_raw_text",
            output_schema="linux.lsmod.v1",
            description="List loaded kernel modules via lsmod",
            platform="linux", requires_path="/proc/modules"),
        "uptime": CommandSpec(
            command_id="uptime", binary_name="uptime", fixed_arguments=(),
            allowed_flags=(), min_windows_build=0, requires_admin=False,
            timeout_seconds=5, parser_name="parse_raw_text",
            output_schema="linux.uptime.v1",
            description="Uptime and load averages",
            platform="linux"),
        "mem_info": CommandSpec(
            command_id="mem_info", binary_name="free", fixed_arguments=("-m",),
            allowed_flags=(), min_windows_build=0, requires_admin=False,
            timeout_seconds=5, parser_name="parse_raw_text",
            output_schema="linux.free.v1",
            description="Memory and swap usage via free -m",
            platform="linux"),
        "disk_info": CommandSpec(
            command_id="disk_info", binary_name="df", fixed_arguments=("-h",),
            allowed_flags=(), min_windows_build=0, requires_admin=False,
            timeout_seconds=10, parser_name="parse_raw_text",
            output_schema="linux.df.v1",
            description="Filesystem space via df -h",
            platform="linux"),
    }

    @classmethod
    def get_spec(cls, command_id: str) -> Optional[CommandSpec]:
        """Retrieves a command specification by its canonical ID.

        On Linux the Linux catalog wins; a Windows-only ID returns its
        Windows spec so the executor can report it unsupported honestly.
        """
        if sys.platform.startswith("linux") and command_id in cls.LINUX_CATALOG:
            return cls.LINUX_CATALOG[command_id]
        return cls.CATALOG.get(command_id) or cls.LINUX_CATALOG.get(command_id)

    @classmethod
    def list_available_commands(cls, current_build: Optional[int] = None) -> List[Dict[str, Any]]:
        """Lists registered commands filtered by host OS build compatibility."""
        results = []
        catalog = cls.LINUX_CATALOG if sys.platform.startswith("linux") else cls.CATALOG
        for cmd_id, spec in sorted(catalog.items()):
            if spec.platform == "linux":
                has_binary = cls.resolve_executable_path(spec.binary_name) is not None
                has_fallback = (
                    cmd_id == "driver_list"
                    and os.path.isfile("/proc/modules")
                    and os.access("/proc/modules", os.R_OK)
                )
                is_supported = has_binary or has_fallback
                if is_supported and spec.requires_path:
                    is_supported = os.path.exists(spec.requires_path)
            else:
                is_supported = True if current_build is None else (current_build >= spec.min_windows_build)
            results.append({
                "command_id": cmd_id,
                "binary": spec.binary_name,
                "description": spec.description,
                "min_build": spec.min_windows_build,
                "supported": is_supported,
                "requires_path": spec.requires_path,
                "requires_admin": spec.requires_admin,
                "output_schema": spec.output_schema,
                "platform": spec.platform
            })
        return results

    @classmethod
    def resolve_executable_path(cls, binary_name: str) -> Optional[str]:
        """Resolves system binary within trusted system paths only."""
        if sys.platform.startswith("linux"):
            if "/" in binary_name:
                return None
            for d in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
                candidate = os.path.join(d, binary_name)
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    return candidate
            return None
        windir = os.environ.get("WINDIR", r"C:\Windows")
        sys32 = os.path.join(windir, "System32")
        candidate = os.path.join(sys32, binary_name)
        if os.path.isfile(candidate):
            return candidate

        # Fallback strictly to trusted system directories (SysWOW64, Windows)
        syswow64 = os.path.join(windir, "SysWOW64", binary_name)
        if os.path.isfile(syswow64):
            return syswow64
        win_bin = os.path.join(windir, binary_name)
        if os.path.isfile(win_bin):
            return win_bin
        return None
