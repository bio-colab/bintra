"""Bintra CLI commands: Live process inventory, mitigations, module hosting, file locks and leak profiling."""
from bintra_cli import print_intro
from bintra_reporting.contract import render
import argparse
import sys

from bintra_cli.commands._common import add_summary_argument, summarize_report


from windows_intelligence import (
    ProcessMitigationInspector
)


def _metric(value):
    if value is None:
        return "N/A"
    return f"{value:.2f}" if isinstance(value, float) else str(value)


def cmd_process_mitigations(cmd: str) -> None:
    """bintra process-mitigations"""
    parser = argparse.ArgumentParser(description="Inspect Windows process exploit mitigations (DEP, ASLR, CFG)")
    parser.add_argument("command")
    parser.add_argument("--pid", type=int, required=True, help="Target process ID")
    args = parser.parse_args()

    from security import ExecutionGuard, Capability
    ExecutionGuard.request_access(
        component="cli",
        operation="process-mitigations",
        target=f"pid:{args.pid}",
        capability=Capability.PROCESS_QUERY,
        access_mode="QUERY",
    )
    res = ProcessMitigationInspector.inspect_process(pid=args.pid)
    print(render(cmd, res, indent=2, default=str))
    return


def cmd_file_locks(cmd: str) -> None:
    """bintra file-locks"""
    parser = argparse.ArgumentParser(prog="bintra file-locks", description="Detect processes locking a target file")
    parser.add_argument("--file", "--binary", "--input", "--target", "-f", dest="file", required=True,
                        help="Path to file to inspect for locks (canonical: --file)")
    args = parser.parse_args(sys.argv[2:])
    from security import ExecutionGuard, Capability
    ExecutionGuard.request_access(
        component="cli",
        operation="file-locks",
        target=args.file,
        capability=Capability.PROCESS_QUERY,
        access_mode="QUERY"
    )
    from windows_intelligence.process_intelligence import FileUsageInspector
    res = FileUsageInspector.inspect_file_locks(args.file)
    print(render(cmd, res, indent=2, ensure_ascii=False))
    return


def cmd_proc_modules(cmd: str) -> None:
    """bintra proc-modules"""
    parser = argparse.ArgumentParser(prog="bintra proc-modules", description="Find processes hosting a loaded DLL")
    parser.add_argument("--module", required=True, help="Module/DLL name or keyword")
    args = parser.parse_args(sys.argv[2:])
    from security import ExecutionGuard, Capability
    ExecutionGuard.request_access(
        component="cli",
        operation="proc-modules",
        target=args.module,
        capability=Capability.PROCESS_QUERY,
        access_mode="QUERY"
    )
    from windows_intelligence.process_intelligence import ModuleInventory
    res = ModuleInventory.find_processes_hosting_module(args.module)
    print(render(cmd, res, indent=2, ensure_ascii=False))
    return


def cmd_proc_list(cmd: str) -> None:
    """bintra proc-list"""
    parser = argparse.ArgumentParser(prog="bintra proc-list", description="List running processes with Task Manager telemetry")
    parser.add_argument("--limit", type=int, default=50, help="Maximum processes to display (default: 50)")
    parser.add_argument("--sort", choices=["memory", "commit", "threads", "handles", "pid", "name"], default="memory", help="Sort column")
    parser.add_argument("--query", default=None, help="Filter by name, PID, or image path")
    parser.add_argument("--resolve-users", action="store_true", help="Resolve user accounts")
    parser.add_argument("--format", choices=["json", "md"], default="md", help="Output format")
    add_summary_argument(parser)
    args = parser.parse_args(sys.argv[2:])
    from security import ExecutionGuard, Capability
    ExecutionGuard.request_access(
        component="cli",
        operation="proc-list",
        target="ProcessTable",
        capability=Capability.PROCESS_QUERY,
        access_mode="QUERY"
    )
    from windows_intelligence.process_intelligence import TaskManagerInspector
    res = TaskManagerInspector.list_processes(limit=args.limit, sort_by=args.sort, query=args.query, resolve_users=args.resolve_users)
    if args.format == "md" and not args.summary:
        print_intro(cmd, res)
        lines = [
            f"# {'Linux' if res.get('platform') == 'linux' else 'Windows Task Manager'} - Active Processes ({res.get('matched_processes', len(res.get('processes', [])))} matches)",
            f"- **Total System Processes:** {res.get('total_processes', 0)}",
            f"- **Sorted By:** `{res.get('sort_by', 'memory')}`",
            "",
            f"| PID | Name | RAM (MB) | {'VmSize' if res.get('platform') == 'linux' else 'Commit'} (MB) | Threads | Handles | Session | Arch | User |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for p in res.get("processes", []):
            lines.append(
                f"| {p.get('process_id')} | `{p.get('executable_name')}` | {_metric(p.get('working_set_mb'))} | "
                f"{_metric(p.get('commit_mb'))} | {p.get('thread_count', 0)} | {_metric(p.get('handle_count'))} | "
                f"{_metric(p.get('session_id'))} | {p.get('architecture', 'Unknown')} | {p.get('user', 'Unknown')} |"
            )
        print("\n".join(lines))
    else:
        if args.summary:
            print(render(cmd, res, shown=summarize_report(res),
                         separators=(",", ":"), ensure_ascii=False, default=str))
        else:
            print(render(cmd, res, indent=2, ensure_ascii=False))
    return


def cmd_proc_search(cmd: str) -> None:
    """bintra proc-search"""
    parser = argparse.ArgumentParser(prog="bintra proc-search", description="Search processes by keyword, PID, or name")
    parser.add_argument("--query", required=True, help="Search query (substring in name, PID, user, or image path)")
    parser.add_argument("--limit", type=int, default=25, help="Maximum results (default: 25)")
    parser.add_argument("--format", choices=["json", "md"], default="md", help="Output format")
    args = parser.parse_args(sys.argv[2:])
    from security import ExecutionGuard, Capability
    ExecutionGuard.request_access(
        component="cli",
        operation="proc-search",
        target=args.query,
        capability=Capability.PROCESS_QUERY,
        access_mode="QUERY"
    )
    from windows_intelligence.process_intelligence import TaskManagerInspector
    res = TaskManagerInspector.search_processes(query=args.query, max_results=args.limit)
    if args.format == "md":
        print_intro(cmd, res)
        lines = [
            f"# Process Search Results for `{args.query}` ({res.get('matched_processes', 0)} matches)",
            "",
            f"| PID | Name | RAM (MB) | {'VmSize' if res.get('platform') == 'linux' else 'Commit'} (MB) | Threads | Handles | Session | Arch | Image Path |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for p in res.get("processes", []):
            img = p.get("image_path") or "N/A"
            lines.append(
                f"| {p.get('process_id')} | `{p.get('executable_name')}` | {_metric(p.get('working_set_mb'))} | "
                f"{_metric(p.get('commit_mb'))} | {p.get('thread_count', 0)} | {_metric(p.get('handle_count'))} | "
                f"{_metric(p.get('session_id'))} | {p.get('architecture', 'Unknown')} | `{img}` |"
            )
        print("\n".join(lines))
    else:
        print(render(cmd, res, indent=2, ensure_ascii=False))
    return


def cmd_proc_info(cmd: str) -> None:
    """bintra proc-info"""
    parser = argparse.ArgumentParser(prog="bintra proc-info", description="Deep Task Manager forensic telemetry for a process")
    from windows_intelligence.process_intelligence import TaskManagerInspector
    parser.add_argument("--fields", nargs="+", choices=TaskManagerInspector.SNAPSHOT_FIELDS,
                        help="Only return selected process snapshot fields")
    parser.add_argument("--pid", type=int, required=True, help="Target process ID (PID)")
    parser.add_argument("--format", choices=["json", "md"], default="md", help="Output format")
    args = parser.parse_args(sys.argv[2:])
    from security import ExecutionGuard, Capability
    ExecutionGuard.request_access(
        component="cli",
        operation="proc-info",
        target=str(args.pid),
        capability=Capability.PROCESS_QUERY,
        access_mode="QUERY"
    )
    res = TaskManagerInspector.get_process_details(args.pid, fields=args.fields)
    if args.format == "md" and args.fields:
        print_intro(cmd, res)
        print("\n".join(f"- **{key}:** {value}" for key, value in res.items()))
        return
    if args.format == "md":
        print_intro(cmd, res)
        mem = res.get("memory", {})
        cpu = res.get("cpu_and_timing", {})
        ioc = res.get("io_counters", {})
        sec = res.get("security", {})
        mit = res.get("mitigations", {})
        lines = [
            f"# Process Telemetry Dossier: PID {res.get('process_id')} (`{res.get('executable_name')}`)",
            f"- **Status:** `{res.get('status')}`",
            f"- **Parent PID:** `{res.get('parent_process_id')}`",
            f"- **Image Path:** `{res.get('image_path')}`",
            f"- **Command Line:** `{res.get('command_line')}`",
            f"- **Architecture:** `{res.get('architecture')}` | **Session ID:** `{_metric(res.get('session_id'))}`",
            f"- **User:** `{sec.get('user')}` | **Elevated:** `{sec.get('is_elevated')}` | **Integrity:** `{sec.get('integrity_level')}`",
            f"- **Threads:** {res.get('thread_count')} | **Handles:** {_metric(res.get('handle_count'))}",
            "",
            "## Memory Telemetry (PSAPI)",
            f"- **Working Set (RAM):** {_metric(mem.get('working_set_mb'))} MB (Peak: {_metric(mem.get('peak_working_set_mb'))} MB)",
            f"- **{'Virtual size' if res.get('platform') == 'linux' else 'Commit Charge'}:** {_metric(mem.get('commit_mb'))} MB (Peak: {_metric(mem.get('peak_commit_mb'))} MB)",
            f"- **Paged / Non-Paged Pool:** {_metric(mem.get('paged_pool_mb'))} MB / {_metric(mem.get('non_paged_pool_mb'))} MB",
            f"- **Page Faults:** {_metric(mem.get('page_fault_count'))}",
            "",
            "## CPU & Lifetime Telemetry",
            f"- **Creation Time (UTC):** `{cpu.get('creation_time_utc')}`",
            f"- **Uptime:** {_metric(cpu.get('uptime_hours'))} hours ({_metric(cpu.get('uptime_seconds'))} s)",
            f"- **CPU Total:** {_metric(cpu.get('total_cpu_time_seconds'))} s (User: {_metric(cpu.get('user_cpu_time_seconds'))} s, Kernel: {_metric(cpu.get('kernel_cpu_time_seconds'))} s)",
            "",
            "## I/O Counters",
            f"- **Read Data:** {_metric(ioc.get('read_transfer_mb'))} MB ({_metric(ioc.get('read_operation_count'))} ops)",
            f"- **Write Data:** {_metric(ioc.get('write_transfer_mb'))} MB ({_metric(ioc.get('write_operation_count'))} ops)",
            "",
            "## Exploit Mitigations",
            f"- **DEP:** `{mit.get('dep', {}).get('enabled')}` (Permanent: `{mit.get('dep', {}).get('permanent')}`)",
            f"- **ASLR:** `{mit.get('aslr', {}).get('bottom_up_randomization')}` (High Entropy: `{mit.get('aslr', {}).get('high_entropy')}`)",
            f"- **CFG:** `{mit.get('cfg', {}).get('enabled')}`",
            "",
            "## Network & Services",
            f"- **Active TCP Sockets:** {len(res.get('active_tcp_connections', []))}",
            f"- **Hosted Services:** {len(res.get('hosted_services', []))}",
            f"- **Loaded Modules Sample:** {res.get('loaded_modules_count', 0)} total"
        ]
        print("\n".join(lines))
    else:
        print(render(cmd, res, indent=2, ensure_ascii=False))
    return


def cmd_sys_perf(cmd: str) -> None:
    """bintra sys-perf"""
    parser = argparse.ArgumentParser(prog="bintra sys-perf", description="System performance and optional Windows live samples")
    parser.add_argument("--samples", type=int, help="2..20 snapshots, includes the baseline")
    parser.add_argument("--interval-ms", type=int, default=1000, help="100..5000 ms, up to 30 seconds total delay")
    parser.add_argument("--pid", type=int, help="Include memory region metadata changes for this PID")
    parser.add_argument("--file-path", help="Observe users of one absolute local file")
    parser.add_argument("--format", choices=["json", "md"], default="md", help="Output format")
    args = parser.parse_args(sys.argv[2:])
    from security import ExecutionGuard, Capability
    ExecutionGuard.request_access(
        component="cli",
        operation="sys-perf",
        target="SystemPerformance",
        capability=Capability.DEVICE_QUERY,
        access_mode="QUERY"
    )
    from windows_intelligence.process_intelligence.live_telemetry import performance
    try:
        res = performance(args.samples, args.interval_ms, args.pid, args.file_path)
    except ValueError as exc:
        parser.error(str(exc))
    if args.format == "md" and "timeline" in res:
        print_intro(cmd, res)
        print("| UTC | CPU % | RAM % | Started | Exited |")
        print("|---|---:|---:|---:|---:|")
        for item in res["timeline"]:
            system = item["system"]
            started = len(item["started"]) if item["started"] is not None else None
            exited = len(item["exited"]) if item["exited"] is not None else None
            print(f"| {item['end_utc']} | {_metric(system.get('cpu_pct'))} | {_metric(system.get('ram_pct'))} "
                  f"| {_metric(started)} | {_metric(exited)} |")
        for finding in res["findings"]:
            print("-", finding["code"], finding.get("volume", ""))
        return
    if args.format == "md":
        print_intro(cmd, res)
        mem = res.get("memory", {})
        upt = res.get("uptime", {})
        top = res.get("topology", {})
        lines = [
            "# Linux - System Performance Overview" if res.get("platform") == "linux" else "# Windows Task Manager - System Performance Overview",
            f"- **Status:** `{res.get('status')}`",
            f"- **Instant CPU Utilization:** **{_metric(res.get('cpu_utilization_percent'))}%**",
            "",
            "## Physical Memory (RAM)",
            f"- **Total Installed:** {_metric(mem.get('total_physical_gb'))} GB",
            f"- **In Use:** {_metric(mem.get('used_physical_gb'))} GB ({_metric(mem.get('memory_load_percent'))}%)",
            f"- **Available:** {_metric(mem.get('available_physical_gb'))} GB",
            "",
            "## Commit Limits" if res.get("platform") == "linux" else "## Commit Limits (Pagefile)",
            f"- **Committed:** {_metric(mem.get('committed_gb'))} GB / {_metric(mem.get('commit_limit_gb'))} GB ({_metric(mem.get('commit_percent'))}%)",
            "",
            "## System Uptime & Topology",
            f"- **System Uptime:** {_metric(upt.get('uptime_days'))} days ({_metric(upt.get('uptime_hours'))} hours)",
            f"- **Boot Time (UTC):** `{_metric(upt.get('boot_time_utc'))}`",
            f"- **Total Active Processes:** {top.get('total_processes', 0):,}",
            f"- **Total Active Threads:** {top.get('total_threads', 0):,}",
        ]
        print("\n".join(lines))
    else:
        print(render(cmd, res, indent=2, ensure_ascii=False))
    return


def cmd_proc_profile(cmd: str) -> None:
    """bintra proc-profile, process-profile, leak-audit"""
    parser = argparse.ArgumentParser(prog=f"bintra {cmd}", description="Process longitudinal resource profiler and leak diagnosis engine (Private Bytes, Working Set, Handles, GDI/USER)")
    parser.add_argument("command", help="Command name or positional argument")
    parser.add_argument("pos_pid", nargs="?", type=int, default=None, help="Target process ID (PID)")
    parser.add_argument("--pid", "-p", dest="flag_pid", type=int, default=None, help="Target process ID (PID)")
    parser.add_argument("--samples", "-n", type=int, default=10, help="Number of consecutive samples to record (default: 10)")
    parser.add_argument("--interval", "-i", type=float, default=0.2, help="Sampling interval in seconds (default: 0.2)")
    parser.add_argument("--format", choices=["json", "md"], default="json", help="Output format (json or md)")
    args = parser.parse_args(sys.argv[1:])
    target_pid = args.flag_pid or args.pos_pid
    if target_pid is None:
        parser.error("Target process PID is required (positional or via -p / --pid)")

    from security import ExecutionGuard, Capability
    ExecutionGuard.request_access(
        component="cli",
        operation=cmd,
        target=f"pid:{target_pid}",
        capability=Capability.PROCESS_QUERY,
        # QUERY (not READ): READ triggers filesystem path canonicalization,
        # which rejects "pid:N" on Windows as an Alternate Data Stream.
        access_mode="QUERY",
        metadata={"command": cmd, "pid": target_pid}
    )

    from windows_intelligence.process_intelligence import ProcessLongitudinalProfiler
    report = ProcessLongitudinalProfiler.profile_pid_longitudinal(
        pid=target_pid,
        samples_count=args.samples,
        interval_seconds=args.interval
    )
    if args.format == "md":
        print_intro(cmd, report)
        m = report.get("metrics_summary", {})
        lines = [
            f"# Process Longitudinal Profiling Report: PID `{target_pid}`",
            f"- **Classification:** `{report.get('behavior_classification')}`",
            f"- **Diagnosis:** {report.get('diagnostic_explanation')}",
            f"- **Total Samples:** {report.get('total_samples')}",
            f"- **Private Bytes (MB):** Initial={m.get('initial_private_bytes_mb')} -> Final={m.get('final_private_bytes_mb')} (Delta={m.get('delta_private_bytes_mb')}, Slope={m.get('slope_private_bytes_mb_per_sample')} MB/sample)",
            f"- **Working Set (MB):** Initial={m.get('initial_working_set_mb')} -> Final={m.get('final_working_set_mb')} (Delta={m.get('delta_working_set_mb')})",
            f"- **Kernel Handles:** Initial={m.get('initial_kernel_handles')} -> Final={m.get('final_kernel_handles')} (Delta={m.get('delta_kernel_handles')})",
            f"- **GDI Handles:** Initial={m.get('initial_gdi_handles')} -> Final={m.get('final_gdi_handles')} (Delta={m.get('delta_gdi_handles')})",
            f"- **Saturation Plateau:** {m.get('is_saturation_plateau', False)}"
        ]
        print("\n".join(lines))
    else:
        print(render(cmd, report, indent=2, ensure_ascii=False))
    return

