# -*- coding: utf-8 -*-
"""
Safe Command Execution Harness.
Executes pre-registered, read-only Windows commands strictly without shell=True,
enforcing timeouts, build compatibility gates, and typed schema validation.
"""

import sys
import time
from datetime import datetime, timezone
from typing import Dict, Any, Optional, Tuple

from .command_catalog import CommandCatalog
from .output_parsers import OutputParsers


class CommandExecutor:
    """
    Executes diagnostic commands defined in the CommandCatalog with strict
    safety invariants: no arbitrary shell invocations, mandatory timeouts,
    argument whitelisting, and structured output parsing.
    """

    @staticmethod
    def _format_proc_modules_as_lsmod(max_bytes: int = 5 * 1024 * 1024) -> Tuple[str, bool]:
        """Read /proc/modules directly and format as lsmod-compatible text with truncation tracking."""
        lines = ["Module                  Size  Used by"]
        with open("/proc/modules", "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read(max_bytes + 1)
        is_truncated = len(raw) > max_bytes
        if is_truncated:
            raw = raw[:max_bytes]
            last_nl = raw.rfind("\n")
            if last_nl != -1:
                raw = raw[:last_nl]
        for line in raw.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            mod_name, size, refcount = parts[0], parts[1], parts[2]
            deps = parts[3].rstrip(",") if len(parts) >= 4 else ""
            if deps == "-":
                deps = ""
            used_by = f"{refcount} {deps}".rstrip()
            lines.append(f"{mod_name:<23} {size:>6}  {used_by}")
        return "\n".join(lines) + "\n", is_truncated

    @classmethod
    def execute(
        cls,
        command_id: str,
        extra_flags: Optional[Tuple[str, ...]] = None,
        current_build: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Executes a registered command safely and returns parsed JSON.
        """
        spec = CommandCatalog.get_spec(command_id)
        if not spec:
            return {
                "status": "error",
                "command_id": command_id,
                "error": f"Command '{command_id}' is not registered in the immutable CommandCatalog."
            }

        # 0. Platform gate: a spec only runs on its own platform. Windows-only
        # IDs on Linux (and vice versa) are unsupported, never emulated.
        host_platform = "linux" if sys.platform.startswith("linux") else (
            "windows" if sys.platform == "win32" else sys.platform)
        if spec.platform != host_platform:
            return {
                "status": "unsupported",
                "platform": sys.platform,
                "command_id": command_id,
                "error": f"Command '{command_id}' is a {spec.platform} catalog command "
                         f"with no honest {host_platform} equivalent."
            }

        # 0b. Required kernel/systemd interface (cycle 4): lsmod is
        # installed on this VM but /proc/modules is absent, so every
        # driver_list execution failed while list claimed supported.
        # Report unsupported honestly instead of a raw nonzero exit;
        # never synthesize module data the kernel does not expose.
        if spec.requires_path:
            import os
            if not os.path.exists(spec.requires_path):
                return {
                    "status": "unsupported",
                    "platform": sys.platform,
                    "command_id": command_id,
                    "requires_path": spec.requires_path,
                    "error": f"Command '{command_id}' requires {spec.requires_path}, "
                             f"which is absent on this host; {spec.binary_name} "
                             f"cannot enumerate it here.",
                }

        # 1. Build Compatibility Check
        actual_build = current_build
        if actual_build is None and sys.platform == "win32":
            try:
                actual_build = sys.getwindowsversion().build
            except Exception:
                actual_build = None

        if spec.platform == "windows" and actual_build is not None and actual_build < spec.min_windows_build:
            return {
                "status": "error",
                "command_id": command_id,
                "error": f"Command requires Windows Build >= {spec.min_windows_build} (Current: {actual_build})."
            }

        # 2. Administrative Privilege Gate
        if spec.requires_admin:
            from ..security_inspector import WindowsSecurityInspector
            if not WindowsSecurityInspector.is_elevated():
                return {
                    "status": "error",
                    "command_id": command_id,
                    "error": f"Command '{command_id}' requires elevated administrative privileges (spec.requires_admin=True)."
                }

        # 3. Strict Argument Whitelisting Check
        validated_extra = []
        if extra_flags:
            # Flatten any space-separated flag arguments (e.g. "state= all" -> ["state=", "all"])
            flat_flags = []
            for flag in extra_flags:
                if " " in flag:
                    flat_flags.extend(flag.split())
                else:
                    flat_flags.append(flag)

            for flag in flat_flags:
                if flag not in spec.allowed_flags:
                    return {
                        "status": "error",
                        "command_id": command_id,
                        "error": f"Argument '{flag}' is not permitted for command '{command_id}' (Allowed: {spec.allowed_flags})."
                    }
                validated_extra.append(flag)

        # 3. Resolve System Binary Path (with safe procfs fallback for Linux driver_list)
        binary_path = CommandCatalog.resolve_executable_path(spec.binary_name)
        if not binary_path:
            if spec.platform == "linux" and command_id == "driver_list":
                import os
                if os.path.isfile("/proc/modules") and os.access("/proc/modules", os.R_OK):
                    start_time = time.time()
                    from security import ExecutionGuard, Capability, SecurityViolationError
                    try:
                        ExecutionGuard.request_access(
                            component="cmd_executor",
                            operation="execute_command",
                            target=f"{command_id} (/proc/modules)",
                            capability=Capability.SUBPROCESS_CATALOG_EXEC,
                            access_mode="EXECUTE",
                            metadata={"command_id": command_id, "shell": False, "is_catalog_command": True, "fallback": True},
                        )
                    except SecurityViolationError as sec_exc:
                        return {
                            "status": "error",
                            "command_id": command_id,
                            "error": f"Execution blocked by Safety Kernel: {str(sec_exc)}",
                            "decision": "DENY",
                        }
                    try:
                        lsmod_text, is_truncated = cls._format_proc_modules_as_lsmod()
                        elapsed_ms = round((time.time() - start_time) * 1000, 2)
                        parsed_data = OutputParsers.dispatch_parser(spec.parser_name, lsmod_text)
                        return {
                            "status": "success",
                            "subprocess_status": "fallback",
                            "platform": sys.platform,
                            "audit_method": "LINUX_PROC_MODULES_FALLBACK",
                            "command_id": command_id,
                            "schema": spec.output_schema,
                            "executable": "/proc/modules",
                            "arguments": [],
                            "exit_code": 0,
                            "duration_ms": elapsed_ms,
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "is_truncated": is_truncated,
                            "data": parsed_data,
                        }
                    except OSError as exc:
                        return {
                            "status": "unsupported",
                            "platform": sys.platform,
                            "command_id": command_id,
                            "missing_binary": spec.binary_name,
                            "error": f"System executable '{spec.binary_name}' not found and /proc/modules could not be read: {exc}",
                        }
            if spec.platform == "linux":
                return {
                    "status": "unsupported",
                    "platform": sys.platform,
                    "command_id": command_id,
                    "missing_binary": spec.binary_name,
                    "error": f"Command '{command_id}' requires '{spec.binary_name}', which is not installed in trusted system paths.",
                }
            return {
                "status": "error",
                "command_id": command_id,
                "error": f"System executable '{spec.binary_name}' could not be located in trusted system paths."
            }

        # 4. Construct Command Vector (No shell=True)
        cmd_vector = [binary_path, *spec.fixed_arguments, *validated_extra]

        # 5. Mandatory Mediation via Safety Kernel (Fail-Closed)
        from security import ExecutionGuard, Capability, SecurityViolationError
        try:
            ExecutionGuard.request_access(
                component="cmd_executor",
                operation="execute_command",
                target=f"{command_id} ({spec.binary_name})",
                capability=Capability.SUBPROCESS_CATALOG_EXEC,
                access_mode="EXECUTE",
                metadata={"command_id": command_id, "shell": False, "is_catalog_command": True}
            )
        except SecurityViolationError as sec_exc:
            return {
                "status": "error",
                "command_id": command_id,
                "error": f"Execution blocked by Safety Kernel: {str(sec_exc)}",
                "decision": "DENY"
            }

        from security.safe_subprocess import SafeSubprocessBroker

        MAX_OUTPUT_BYTES = 5 * 1024 * 1024  # 5 MB streaming ceiling
        MAX_STDERR_BYTES = 1 * 1024 * 1024  # 1 MB streaming ceiling
        start_time = time.time()
        try:
            with SafeSubprocessBroker._authorized_execution():
                run_res = SafeSubprocessBroker.run_bounded_process(
                    argv=cmd_vector,
                    timeout=spec.timeout_seconds,
                    max_stdout_bytes=MAX_OUTPUT_BYTES,
                    max_stderr_bytes=MAX_STDERR_BYTES,
                    terminate_on_limit=True,
                )
            elapsed_ms = round((time.time() - start_time) * 1000, 2)
            sub_status = run_res.get("status", "error")

            if sub_status == "timeout":
                return {
                    "status": "error",
                    "subprocess_status": "timeout",
                    "command_id": command_id,
                    "exit_code": run_res.get("exit_code"),
                    "stderr": run_res.get("stderr", ""),
                    "error": f"Execution timed out after {spec.timeout_seconds} seconds.",
                }
            if sub_status == "output_limit_exceeded":
                return {
                    "status": "error",
                    "subprocess_status": "output_limit_exceeded",
                    "command_id": command_id,
                    "exit_code": run_res.get("exit_code"),
                    "is_truncated": True,
                    "stderr": run_res.get("stderr", ""),
                    "error": run_res.get("error", "Command output exceeded streaming safety limit."),
                }
            if sub_status != "success":
                return {
                    "status": "error",
                    "subprocess_status": sub_status,
                    "command_id": command_id,
                    "exit_code": run_res.get("exit_code"),
                    "stderr": run_res.get("stderr", ""),
                    "error": run_res.get("error") or f"Command exited with status {run_res.get('exit_code')}.",
                }

            stdout_text = run_res.get("stdout", "")
            parsed_data = OutputParsers.dispatch_parser(spec.parser_name, stdout_text)

            return {
                "status": "success",
                "subprocess_status": "success",
                "platform": sys.platform,
                "audit_method": "LINUX_COMMAND_CATALOG" if spec.platform == "linux" else "WINDOWS_COMMAND_CATALOG",
                "command_id": command_id,
                "schema": spec.output_schema,
                "executable": binary_path,
                "arguments": list(spec.fixed_arguments) + validated_extra,
                "exit_code": run_res.get("exit_code", 0),
                "duration_ms": elapsed_ms,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "is_truncated": False,
                "data": parsed_data,
            }
        except Exception as e:
            return {
                "status": "error",
                "command_id": command_id,
                "error": f"Execution failed with unexpected exception: {str(e)}",
            }
