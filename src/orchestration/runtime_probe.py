# -*- coding: utf-8 -*-
"""
Bintra Runtime Capability Probe & Bounded Resource Admission Gate.
Validates host resource facts and active tool/binary runtime readiness
using zero external dependencies beyond the Python standard library.
"""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import sys
from dataclasses import dataclass
from typing import Any, Dict, Optional

from security import AuditLogger, Capability, ExecutionGuard, PathIdentity


class RuntimeCapabilityError(RuntimeError):
    """Raised on invalid runtime probe metrics or manifest verification failures."""


@dataclass(frozen=True)
class HostResourceSnapshot:
    """Validated non-sensitive host execution resource metrics."""

    operating_system: str
    architecture: str
    cpu_count: int
    available_memory_mb: Optional[int] = None
    total_memory_mb: Optional[int] = None

    def validate(self) -> None:
        if self.cpu_count < 1 or self.cpu_count > 4096:
            raise RuntimeCapabilityError(f"Invalid cpu_count: {self.cpu_count}")
        if self.available_memory_mb is not None and self.available_memory_mb < 0:
            raise RuntimeCapabilityError(f"Invalid available_memory_mb: {self.available_memory_mb}")
        if self.total_memory_mb is not None and self.total_memory_mb < 0:
            raise RuntimeCapabilityError(f"Invalid total_memory_mb: {self.total_memory_mb}")


def _query_host_memory_mb() -> tuple[Optional[int], Optional[int]]:
    """Queries free/total physical RAM on Windows or Linux using stdlib only."""
    if sys.platform == "win32":
        try:
            import ctypes

            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                mib = 1024 * 1024
                return int(stat.ullAvailPhys // mib), int(stat.ullTotalPhys // mib)
        except Exception:
            return None, None
    elif os.path.isfile("/proc/meminfo"):
        try:
            avail_kb: Optional[int] = None
            total_kb: Optional[int] = None
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        total_kb = int(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        avail_kb = int(line.split()[1])
                    if total_kb is not None and avail_kb is not None:
                        break
            return (
                (avail_kb // 1024) if avail_kb is not None else None,
                (total_kb // 1024) if total_kb is not None else None,
            )
        except Exception:
            return None, None
    return None, None


class ResourceAdmissionGate:
    """Computes safe bounded parallelism limits for local Bintra orchestration."""

    @staticmethod
    def capture_host_snapshot() -> HostResourceSnapshot:
        avail_mb, total_mb = _query_host_memory_mb()
        snap = HostResourceSnapshot(
            operating_system=platform.system() or "Unknown",
            architecture=platform.machine() or "Unknown",
            cpu_count=max(1, os.cpu_count() or 1),
            available_memory_mb=avail_mb,
            total_memory_mb=total_mb,
        )
        snap.validate()
        return snap

    @classmethod
    def recommend_worker_budget(
        cls,
        *,
        snapshot: Optional[HostResourceSnapshot] = None,
        requested_workers: Optional[int] = None,
        mode: str = "balanced",
        max_cap: int = 4,
    ) -> Dict[str, Any]:
        """Recommends a bounded worker pool size that avoids memory or thread oversubscription."""
        snap = snapshot or cls.capture_host_snapshot()
        snap.validate()
        safe_mode = mode if mode in ("latency", "balanced", "efficiency") else "balanced"

        if safe_mode == "latency":
            mode_cap = snap.cpu_count
        elif safe_mode == "efficiency":
            mode_cap = max(1, snap.cpu_count // 2)
        else:
            mode_cap = max(1, round(snap.cpu_count * 0.75))

        mem_cap = max_cap
        reason = "policy_mode"
        if snap.available_memory_mb is not None:
            if snap.available_memory_mb < 384:
                mem_cap = 1
                reason = "low_memory_headroom"
            elif snap.available_memory_mb < 1024:
                mem_cap = min(2, max_cap)
                reason = "moderate_memory_headroom"

        if requested_workers is not None:
            if isinstance(requested_workers, bool) or int(requested_workers) < 1:
                raise ValueError(f"requested_workers must be a positive integer >= 1, got {requested_workers!r}")
            target = int(requested_workers)
        else:
            target = mode_cap
        workers = max(1, min(target, snap.cpu_count, mode_cap, mem_cap, max_cap))
        return {
            "max_workers": workers,
            "mode": safe_mode,
            "reason": reason,
            "cpu_count": snap.cpu_count,
            "available_memory_mb": snap.available_memory_mb,
            "total_memory_mb": snap.total_memory_mb,
        }


class RuntimeCapabilityProbe:
    """
    Live preflight probe auditing whether external tools and native OS gateways
    required by Bintra capabilities are currently operational on this host.
    """

    @staticmethod
    def verify_tool_artifact(path: str, expected_sha256: str, max_bytes: int = 512 * 1024 * 1024) -> str:
        """
        Mediated SHA-256 verification for an external helper executable/library prior to use.
        """
        expected = str(expected_sha256 or "").strip().lower()
        if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise RuntimeCapabilityError("Invalid expected SHA-256 digest format")
        ExecutionGuard.request_access(
            component="task_orchestrator",
            operation="verify_tool_artifact",
            target=path,
            capability=Capability.FILE_HASH,
            access_mode="READ",
        )
        can = PathIdentity.canonicalize(path)
        if not os.path.isfile(can):
            raise RuntimeCapabilityError(f"Artifact is not a regular file: '{can}'")
        if os.path.getsize(can) > max_bytes:
            raise RuntimeCapabilityError(f"Artifact exceeds maximum size bound ({max_bytes} bytes): '{can}'")
        h = hashlib.sha256()
        with open(can, "rb") as fh:
            while chunk := fh.read(1024 * 1024):
                h.update(chunk)
        actual = h.hexdigest().lower()
        if actual != expected:
            raise RuntimeCapabilityError(f"Artifact SHA-256 mismatch for '{can}'")
        return actual

    @classmethod
    def probe_all(cls) -> Dict[str, Any]:
        """Collects a bounded live readiness report for Bintra runtime domains."""
        snap = ResourceAdmissionGate.capture_host_snapshot()
        budget = ResourceAdmissionGate.recommend_worker_budget(snapshot=snap)

        capstone_ok = False
        try:
            import capstone  # type: ignore  # noqa: F401
            capstone_ok = True
        except Exception:
            capstone_ok = False

        numpy_ok = False
        try:
            import numpy  # type: ignore  # noqa: F401
            numpy_ok = True
        except Exception:
            numpy_ok = False

        ghidra_home = os.environ.get("GHIDRA_HOME", "").strip()
        ghidra_headless_bin: Optional[str] = None
        if ghidra_home:
            cand_name = "analyzeHeadless.bat" if sys.platform == "win32" else "analyzeHeadless"
            cand = os.path.join(ghidra_home, "support", cand_name)
            if os.path.isfile(cand):
                ghidra_headless_bin = cand
        if ghidra_headless_bin is None:
            ghidra_headless_bin = shutil.which("analyzeHeadless.bat" if sys.platform == "win32" else "analyzeHeadless")

        win_native = sys.platform == "win32"
        tamper_detected = AuditLogger.is_tamper_detected()
        bridge_active = False
        try:
            from ghidra_live_bridge import get_active_bridge
            srv = get_active_bridge()
            bridge_active = bool(srv and srv.is_running)
        except Exception:
            bridge_active = False

        domains = {
            "cross_platform_pe": {
                "ready": bool(capstone_ok and numpy_ok),
                "capstone_available": capstone_ok,
                "numpy_available": numpy_ok,
            },
            "windows_native": {
                "ready": bool(win_native),
                "platform": sys.platform,
            },
            "ghidra_headless": {
                "ready": bool(ghidra_headless_bin),
                "ghidra_home_configured": bool(ghidra_home),
            },
            "ghidra_live_bridge": {
                "ready": bridge_active,
                "in_process_active": bridge_active,
            },
            "audit_kernel": {
                "ready": not tamper_detected,
                "tamper_detected": tamper_detected,
            },
        }
        return {
            "host": {
                "operating_system": snap.operating_system,
                "architecture": snap.architecture,
                "cpu_count": snap.cpu_count,
                "available_memory_mb": snap.available_memory_mb,
                "total_memory_mb": snap.total_memory_mb,
            },
            "worker_budget": budget,
            "domains": domains,
        }
