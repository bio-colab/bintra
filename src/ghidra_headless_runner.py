#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Shared Ghidra Headless Analyzer Runner.

Single authoritative execution engine for launching Ghidra's
``analyzeHeadless`` with the Bintra bridge scripts. Used by BOTH the CLI
(``bintra ghidra-headless``) and the MCP server (``bintra_ghidra_headless``)
so that binary discovery, command construction, timeout handling, output
metric parsing, and transient project cleanup can never drift between the
two entry surfaces.

Security note: callers remain responsible for ``ExecutionGuard.request_access``
authorization (their component/operation names are audit-relevant); this module
only executes an already-authorized analysis run and cleans up its transient
Ghidra project through ``GhidraProjectGuard``.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

SRC_DIR = Path(__file__).resolve().parent
REPO_ROOT = SRC_DIR.parent

def get_script_dir() -> Path:
    """Use the scripts shipped beside the runner, or the source checkout."""
    bundled = SRC_DIR / "ghidra_scripts"
    return bundled if bundled.is_dir() else REPO_ROOT / "ghidra_scripts"


SCRIPT_ERROR_MARKERS = [
    "SCRIPT ERROR:",
    "Analysis failed for file:",
    "GhidraScriptLoadException",
    "RuntimeException:",
    "ERROR (GhidraScript)",
    "ERROR: Failed to find a supported JDK",
    "Failed to find a supported JDK",
    "JDK 21+ (64-bit) could not be found",
    "NullPointerException",
]


def _headless_env():
    """Use a configured virtual-environment JDK only for child processes."""
    env = os.environ.copy()
    config = Path(sys.prefix) / "bintra-java-home.txt"
    if sys.prefix != sys.base_prefix and not env.get("JAVA_HOME") and config.is_file():
        home = Path(config.read_text(encoding="utf-8-sig").strip())
        if home.is_absolute() and (home / "bin" / "javac.exe").is_file():
            env["JAVA_HOME"] = str(home)
            env["PATH"] = str(home / "bin") + os.pathsep + env.get("PATH", "")
    return env


def check_environment(launcher, target, directory, env, *, live=False, timeout=15, bundled=True):
    """Prepare only the child environment. Never load a sample or create a project."""
    import importlib.metadata
    import shutil

    root = launcher.parent.parent
    install = root / "Ghidra"
    issues, warnings = [], []
    report = {"mode": "live" if live else "headless", "issues": issues, "warnings": warnings,
              "launcher": str(launcher), "project_dir": str(directory)}
    try:
        with open(target, "rb") as stream:
            stream.read(1)
    except OSError:
        issues.append("target_unreadable")
    directory = Path(directory)
    try:
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=directory):
            pass
    except OSError:
        issues.append("project_not_writable")
    if not install.is_dir():
        # Third-party wrappers may manage their own JVM.
        (issues if live else warnings).append("installation_unverified")
        return report
    try:
        text = (install / "application.properties").read_text(encoding="utf-8")
        props = dict(line.strip().split("=", 1) for line in text.splitlines()
                     if "=" in line and not line.lstrip().startswith("#"))
        report["ghidra_version"] = props["application.version"].strip()
        low = int(props["application.java.min"])
        high = int(props.get("application.java.max", "").strip() or 0)
        report.update(java_min=low, java_max=high or None)
    except (OSError, ValueError, KeyError):
        issues.append("installation_properties_invalid")
        return report
    if not os.access(launcher, os.X_OK):
        issues.append("launcher_not_executable")
    if any(part.startswith(".") for part in directory.parts if part not in (".", "..")):
        issues.append("project_path_hidden")
    if not (root / "support" / "LaunchSupport.jar").is_file():
        issues.append("launch_support_missing")
    if live:
        report["python"] = f"{sys.version_info.major}.{sys.version_info.minor}"
        supported = props.get("application.python.supported", "")
        if supported and report["python"] not in {v.strip() for v in supported.split(",")}:
            issues.append("python_version_incompatible")
        for dist in ("pyghidra", "jpype1"):
            try:
                report[dist] = importlib.metadata.version(dist)
            except importlib.metadata.PackageNotFoundError:
                issues.append(dist + "_missing")
        wheels = install / "Features/PyGhidra/pypkg/dist"
        shipped = {p.name.split("-")[1] for p in wheels.glob("pyghidra-*.whl")}
        if shipped and "pyghidra" in report and report["pyghidra"] not in shipped:
            warnings.append("pyghidra_version_differs")
        if not (install / "Features/PyGhidra/lib/PyGhidra.jar").is_file():
            issues.append("pyghidra_provider_missing")
        if not (get_script_dir() / "BintraLiveBridgeService.py").is_file():
            issues.append("live_script_missing")
    elif bundled and not (get_script_dir() / "BintraGhidraBridge.java").is_file():
        issues.append("bridge_source_missing")
    home = env.get("JAVA_HOME_OVERRIDE") or env.get("JAVA_HOME")
    if not home:
        javac = shutil.which("javac", path=env.get("PATH"))
        if javac:
            home = str(Path(javac).resolve().parent.parent)
    suffix = ".exe" if os.name == "nt" else ""
    if not home or not Path(home).is_absolute():
        issues.append("jdk_not_configured")
        return report
    java = Path(home) / "bin" / ("java" + suffix)
    report["java_home"] = home
    if not java.is_file() or not java.with_name("javac" + suffix).is_file():
        issues.append("jdk_incomplete")
        return report
    env.update(JAVA_HOME=home, JAVA_HOME_OVERRIDE=home, GHIDRA_HOME=str(root),
               GHIDRA_INSTALL_DIR=str(root), PATH=str(java.parent) + os.pathsep + env.get("PATH", ""))
    if "project_not_writable" not in issues and os.name == "nt":
        # LaunchSupport persists java_home.save even on a headless run.
        for key, name in (("APPDATA", "Roaming"), ("LOCALAPPDATA", "Local")):
            folder = directory / "BintraProfile" / name
            try:
                folder.mkdir(parents=True, exist_ok=True)
                with tempfile.NamedTemporaryFile(dir=folder):
                    pass
                env[key] = str(folder)
            except OSError:
                issues.append("profile_not_writable")
                break
    jars = [install / "Framework/Utility/lib/Utility.jar", install / "Features/Base/lib/Base.jar"]
    if live:
        jars.append(install / "Features/PyGhidra/lib/PyGhidra.jar")
    probe = get_script_dir() / "BintraEnvironmentProbe.java"
    try:
        proc = subprocess.run([str(java), str(probe), *map(str, jars)], env=env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=timeout)
        lines = proc.stdout.splitlines()
        values = dict(line.split("=", 1) for line in lines if "=" in line)
        major = int(values["jdk"])
        report.update(java_major=major, java_bits=int(values["bits"]))
        if proc.returncode:
            issues.append("java_probe_failed")
        if major < low or (high and major > high):
            issues.append("java_version_incompatible")
        if report["java_bits"] != 64:
            issues.append("java_requires_64bit")
        for code in ("java_library_access_denied", "java_library_unreadable"):
            if "issue=" + code in lines:
                issues.append(code)
    except subprocess.TimeoutExpired:
        issues.append("java_probe_timeout")
    except (KeyError, ValueError, OSError):
        issues.append("java_probe_failed")
    return report


def scaled_timeout(binary_path: str) -> int:
    """Size-aware default timeout: measured 2026-12-17, a 16KB target
    finished in ~20s while an 8MB target exceeded a flat 300s. Budget
    120s base plus 60s per MiB, capped at 1800s."""
    try:
        size = os.path.getsize(binary_path)
    except OSError:
        size = 0
    return min(1800, 120 + int(60 * size / (1024 * 1024)))


def scaled_maxmem(binary_path: str) -> str:
    """JVM heap for headless Ghidra, bounded by actually available memory
    so a large target cannot OOM the host. Explicit GHIDRA_HEADLESS_MAXMEM
    in the environment always wins (handled by the caller)."""
    available = None
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    available = int(line.split()[1]) * 1024
                    break
    except (OSError, ValueError, IndexError):
        available = None
    if available is None and os.name == "nt":
        # Windows mission 2026-12-19: heap was pinned at 2G on Windows
        # (no /proc) and ntdll extraction OOMed despite 3.3GB free.
        try:
            import ctypes

            class _MemoryStatusEx(ctypes.Structure):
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

            status = _MemoryStatusEx()
            status.dwLength = ctypes.sizeof(_MemoryStatusEx)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                available = int(status.ullAvailPhys)
        except Exception:
            available = None
    if available is None:
        return "2G"
    heap = max(2 << 30, min(4 << 30, available * 3 // 5))
    return f"{heap >> 20}M"



def _prepare_bridge(launcher: Path, source: Path, output: Path, timeout: float, env):
    """Compile only the bundled bridge. Ghidra can load a .class without the OSGi source compiler."""
    home = env.get("JAVA_HOME")
    if os.name != "nt" or not home or not os.path.isabs(home):
        return False, ""
    javac = Path(home) / "bin" / "javac.exe"
    ghidra = launcher.parent.parent / "Ghidra"
    if not javac.is_file() or not ghidra.is_dir():
        return False, ""
    modules = {"Base", "Decompiler", "DB", "Docking", "FileSystem", "Generic",
               "Gui", "Project", "SoftwareModeling", "Utility"}
    libs = sorted(str(jar) for jar in ghidra.glob("*/*/lib/*.jar")
                  if jar.stem in modules or jar.name.startswith("gson-"))
    if not libs:
        return False, ""
    result = subprocess.run(
        [str(javac), "-proc:none", "-encoding", "UTF-8", "-classpath", os.pathsep.join(libs),
         "-d", str(output), str(source)], stdin=subprocess.DEVNULL, capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=timeout, env=env,
    )
    artifact = output / "BintraGhidraBridge.class"
    valid = result.returncode == 0 and artifact.is_file() and artifact.read_bytes().startswith(bytes.fromhex("cafebabe"))
    return valid, (result.stdout + result.stderr)[-4096:]


class GhidraHeadlessRunner:
    """Deterministic, shared ``analyzeHeadless`` execution pipeline."""

    @staticmethod
    def discover_headless_binary(ghidra_path: Optional[str] = None) -> Optional[Path]:
        """Discovers the analyzeHeadless launcher from env/config/common roots."""
        import os

        ghidra_path_val = ghidra_path or os.environ.get("GHIDRA_INSTALL_DIR") or os.environ.get("GHIDRA_HOME")
        headless_name = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
        alt_name = "analyzeHeadless" if os.name == "nt" else "analyzeHeadless.bat"

        if ghidra_path_val:
            p = Path(ghidra_path_val).absolute()
            if p.is_file() and p.name in (headless_name, alt_name):
                return p
            cand = p / "support" / headless_name
            if cand.exists():
                return cand
            alt = p / "support" / alt_name
            if alt.exists():
                return alt

        if ghidra_path:
            return None

        candidates = [
            Path.home() / "tools" / "ghidra",
            Path.home() / "ghidra",
            Path(r"C:\ghidra") if os.name == "nt" else Path("/opt/ghidra"),
            Path(r"C:\tools\ghidra"),
            Path(r"D:\ghidra"),
        ]
        for cand_dir in candidates:
            cand = cand_dir / "support" / headless_name
            if cand.exists():
                return cand
            alt = cand_dir / "support" / alt_name
            if alt.exists():
                return alt
        return None

    @staticmethod
    def parse_bridge_metrics(stdout: str) -> Dict[str, int]:
        """Heuristically extracts summary metrics emitted by BintraGhidraBridge.java."""
        return GhidraHeadlessRunner._bridge_summary(stdout)[0]

    @staticmethod
    def _bridge_summary(stdout: str):
        analyzed_funcs = 0
        total = None
        diagnostics = set()
        extraction_partial = False
        opaque_detected = 0
        cff_detected = 0
        for line in (stdout or "").splitlines():
            if line.startswith("ERROR Invalid symbol count:"):
                diagnostics.add("invalid_symbol_count")
            if line.startswith("Error laying down NT header:"):
                diagnostics.add("nt_header_mapping_failed")
            if line.startswith("WARN ") and "pcode error at" in line:
                diagnostics.add("pcode_warning")
            if line.startswith("WARN ") and "GhidraScriptLoadException:" in line:
                diagnostics.add("script_load_warning")
            if "Proven Invariant Tautologies" in line:
                try:
                    opaque_detected = int(line.rsplit(":", 1)[-1].strip().split()[0])
                except Exception:
                    pass
            elif "Control Flow Flattening" in line:
                try:
                    cff_detected = int(line.rsplit(":", 1)[-1].strip().split()[0])
                except Exception:
                    pass
            elif "Extracted High P-Code & Full CFG for" in line:
                counts = re.search(r"Full CFG for ([0-9]{1,10})\s*/\s*([0-9]{1,10})\b", line)
                if counts:
                    done, seen = map(int, counts.groups())
                    if done <= seen:
                        analyzed_funcs, total = done, seen
            elif "Extraction Partial" in line:
                extraction_partial = True
        return {
            "analyzed_functions_count": analyzed_funcs,
            "total_functions_count": total or 0,
            # Cycle-7 batch C ground truth: ELF 20/27 and PE 126/169
            # with extraction_partial=False (the gap is external/import
            # functions the bridge does not extract). Declare the gap
            # as its own number so "not partial" is never read as
            # "everything analyzed".
            "functions_not_analyzed_count": max(
                (total or 0) - analyzed_funcs, 0),
            "extraction_partial": extraction_partial,
            "opaque_predicates_detected": opaque_detected,
            "cff_backbones_detected": cff_detected,
        }, total, sorted(diagnostics)

    @classmethod
    def run(
        cls,
        binary_path: str,
        apply: bool = False,
        timeout_sec: Optional[int] = None,
        delete_project: bool = True,
        ghidra_path: Optional[str] = None,
        post_script: str = "BintraGhidraBridge.java",
        project_name: Optional[str] = None,
        project_dir: Optional[str] = None,
        max_cpu: Optional[int] = None,
        script_args: Optional[List[str]] = None,
        guard_component: str = "ghidra_headless",
        preflight: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes one headless analysis run and returns a machine-readable result.

        Raises ``FileNotFoundError`` when no Ghidra installation can be discovered.
        """
        from security import Capability, ExecutionGuard, GhidraProjectGuard

        timeout_basis = "explicit" if timeout_sec else "size_scaled"
        if not timeout_sec:
            timeout_sec = scaled_timeout(binary_path)

        ExecutionGuard.request_access(
            component=guard_component,
            operation="ghidra_headless_exec",
            target=binary_path,
            capability=Capability.GHIDRA_HEADLESS_EXEC,
            access_mode="EXECUTE",
            metadata={"shell": False, "apply": apply, "timeout": timeout_sec},
        )
        if apply:
            ExecutionGuard.request_access(
                component=guard_component,
                operation="ghidra_headless_mutate",
                target=binary_path,
                capability=Capability.GHIDRA_PROJECT_MUTATE,
                access_mode="WRITE",
                metadata={"target": "ghidra_project_database"},
            )

        headless_bin = cls.discover_headless_binary(ghidra_path)
        if not headless_bin or not headless_bin.is_file():
            if preflight:
                return {"status": "error", "exit_code": 1, "is_error": True,
                        "preflight": {"mode": preflight, "issues": ["launcher_missing"], "warnings": []},
                        "analysis_started": False}
            raise FileNotFoundError(
                "analyzeHeadless executable not found. Configure GHIDRA_INSTALL_DIR or pass an explicit ghidra path."
            )

        script_dir = get_script_dir()
        proj_name = GhidraProjectGuard.sanitize_project_name(project_name)
        proj_dir = GhidraProjectGuard.resolve_project_dir(project_dir)
        ExecutionGuard.request_access(component=guard_component, operation="ghidra_preflight",
                                      target=proj_dir, capability=Capability.WORKSPACE_WRITE, access_mode="WRITE")
        deadline = time.monotonic() + timeout_sec
        env = _headless_env()
        if not env.get("GHIDRA_HEADLESS_MAXMEM"):
            env["GHIDRA_HEADLESS_MAXMEM"] = scaled_maxmem(binary_path)
        bundled = post_script == "BintraGhidraBridge.java"
        check = check_environment(headless_bin.absolute(), binary_path, proj_dir, env,
                                  live=preflight == "live", bundled=bundled,
                                  timeout=max(.01, min(15, timeout_sec)))
        if preflight and "installation_unverified" in check["warnings"]:
            check["warnings"].remove("installation_unverified")
            check["issues"].append("installation_unverified")
        if check["issues"] or preflight:
            failed = bool(check["issues"])
            return {"status": "error" if failed else "partial_success" if check["warnings"] else "ok",
                    "exit_code": 1 if failed else 0, "is_error": failed, "preflight": check,
                    "analysis_started": False, "timeout_seconds": timeout_sec,
                    "timeout_basis": timeout_basis,
                    "jvm_maxmem": env.get("GHIDRA_HEADLESS_MAXMEM")}
        GhidraProjectGuard.register_and_prepare_project(guard_component, proj_dir, proj_name)

        effective_script_args = list(script_args or [])
        if apply and "apply" not in effective_script_args:
            effective_script_args.append("apply")
        # Recognize both key=value and the pair form the bridge accepts, so
        # an explicit caller budget is never silently overridden by ours.
        if not any(isinstance(a, str) and (a == "budget_seconds" or a.startswith("budget_seconds="))
                   for a in effective_script_args):
            # Bridge decompilation gets a declared share of the budget so a
            # large binary yields partial coverage, not a bare timeout.
            effective_script_args.append(f"budget_seconds={max(60, timeout_sec // 4)}")
        if not any(isinstance(a, str) and (a == "max_functions" or a.startswith("max_functions="))
                   for a in effective_script_args):
            effective_script_args.append("max_functions=1500")

        compiled = False
        compiler_log = ""
        if bundled:
            env["BINTRA_ROOT"] = str(REPO_ROOT if SRC_DIR.name == "src" else SRC_DIR)
            env["PYTHON_EXE"] = sys.executable
        cmd = [str(headless_bin), proj_dir, proj_name, "-import", binary_path, "-overwrite",
               # Bounded analysis phase: on a small-CPU host full analysis of
               # a large binary exceeds any sane outer timeout and yields
               # nothing. Ghidra stops analysis at this budget and still
               # runs the bridge; partiality is declared in the result.
               "-analysisTimeoutPerFile", str(max(60, timeout_sec // 4))]
        try:
            with tempfile.TemporaryDirectory(prefix="bridge_", dir=proj_dir) as temp:
                if bundled:
                    compiled, compiler_log = _prepare_bridge(headless_bin, script_dir / post_script, Path(temp), max(.01, deadline - time.monotonic()), env)
                cmd.extend(["-scriptPath", temp if compiled else str(script_dir)])
                if max_cpu:
                    cmd.extend(["-max-cpu", str(max_cpu)])
                cmd.extend(["-postScript", "BintraGhidraBridge.class" if compiled else post_script, *effective_script_args])
                proc = subprocess.run(
                    cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", env=env,
                    timeout=max(0.01, deadline - time.monotonic()),
                )
                stdout, stderr = proc.stdout or "", proc.stderr or ""
                returncode, timed_out = proc.returncode, False
        except subprocess.TimeoutExpired as tex:
            stdout = tex.stdout if isinstance(tex.stdout, str) else ""
            stderr = tex.stderr if isinstance(tex.stderr, str) else ""
            returncode, timed_out = 124, True
        finally:
            project_cleaned = False
            if delete_project:
                project_cleaned = GhidraProjectGuard.clean_transient_project(guard_component, proj_dir, proj_name)

        combined = stdout + "\n" + stderr
        bridge_completed = bundled and "[Bintra] Analysis Complete:" in stdout
        # Every Ghidra WARN line is declared in analysis_warnings (measured
        # 2026-12-18: 9 WARN lines in stdout were reported as zero warnings).
        # Dedupe stdout/stderr mirrors of the same diagnostic; cap the list
        # and declare the true total so truncation is never silent.
        warnings = []
        seen_warnings = set()
        for line in combined.splitlines():
            stripped = line.strip()
            if not stripped.startswith("WARN "):
                continue
            key = stripped[5:].strip().removesuffix(" (java)")
            if key in seen_warnings:
                continue
            seen_warnings.add(key)
            warnings.append(stripped)
        warnings_total = len(warnings)
        warnings = warnings[:200]
        # Ghidra may mirror a nonfatal analyzer warning to stderr as an exception.
        # Exclude only that exact diagnostic after both analysis passes succeeded;
        # generic WARN lines stay subject to script-error markers below.
        exempt = []
        if (bridge_completed and returncode == 0 and "REPORT: Analysis succeeded" in stdout
                and "REPORT: Post-analysis succeeded" in stdout):
            for line in stdout.splitlines():
                if (line.startswith("WARN ") and "GhidraScriptLoadException:" in line
                        and "bundle containing script:" in line and ".java" in line
                        and "BintraGhidraBridge" not in line):
                    exempt.append(line.strip())
        mirrored = {w[4:].strip().removesuffix(" (java)") for w in exempt}
        has_script_error = any(
            marker in line for line in combined.splitlines()
            if line.strip() not in exempt and line.strip() not in mirrored
            for marker in SCRIPT_ERROR_MARKERS
        )
        if compiled and not bridge_completed:
            has_script_error = True
        effective_exit = returncode if returncode != 0 else (1 if has_script_error else 0)
        metrics, total, diagnostics = cls._bridge_summary(stdout)
        # Surface decompiled C bodies from the bridge export (bounded).
        decompiled_sample = []
        m = re.search(r"Exported P-Code & CFG JSON to: (\S+)", stdout or "")
        if m:
            try:
                import json as _json
                with open(m.group(1), encoding="utf-8") as _fh:
                    _payload = _json.load(_fh)
                for _fn in _payload.get("functions", []):
                    if _fn.get("decompiled_c"):
                        decompiled_sample.append({
                            "name": _fn.get("name"),
                            "entry_point": _fn.get("entry_point"),
                            "decompiled_c": _fn["decompiled_c"][:2000]})
                    if len(decompiled_sample) >= 8:
                        break
            except Exception:
                decompiled_sample = []
        incomplete = bundled and (total is None or total == 0 or metrics["analyzed_functions_count"] < total)

        return {
            "command": cmd,
            "preflight": check,
            "analysis_started": "REPORT: Processing input files" in stdout,
            "status": "error" if effective_exit else "partial_success" if (
                warnings or diagnostics or incomplete
                or metrics.get("extraction_partial")
                or "Analysis timed out" in combined) else "ok",
            "enumerated_functions_count": total,
            "decompiled_sample": decompiled_sample,
            "ghidra_diagnostics": diagnostics,
            "analysis_warnings": warnings,
            "analysis_warnings_count": warnings_total,
            "bridge_completed": bridge_completed,
            "precompiled_bridge": compiled,
            "compiler_log": compiler_log,
            "headless_binary": str(headless_bin),
            "exit_code": effective_exit,
            "raw_returncode": returncode,
            "is_timeout": timed_out,
            "timeout_seconds": timeout_sec,
            "timeout_basis": timeout_basis,
            "analysis_partial": "Analysis timed out" in combined,
            "jvm_maxmem": env.get("GHIDRA_HEADLESS_MAXMEM"),
            "script_error_detected": has_script_error,
            "is_error": effective_exit != 0,
            "project_name": proj_name,
            "project_dir": proj_dir,
            "project_cleaned": project_cleaned,
            "stdout": stdout,
            "stderr": stderr,
            "epistemic_classification": "GHIDRA_HEADLESS_BATCH_EXECUTION",
            **metrics,
        }
