"""Report rollout groups. CLI aliases point to an existing producer, not a new tool."""
import os

GROUPS = {
    "pilot": {
        "binary_diff": "diff-binaries",
        "resolve_dependencies": "resolve-deps",
        "etw_capture": "etw-capture",
        "triage_binary": "triage triage-binary",
    },
    "windows": {
        "windows_env_audit": "win-audit",
        "inspect_crash_reports": "wer-inspect",
        "correlate_failure_evidence": "diagnose",
        "win_catalog_cmd": "win-cmd",
        "registry_audit": "reg-audit registry-read reg-read reg-search reg-import",
        "hardware_audit": "hw-audit",
        "port_audit": "port-audit",
        "hardware_topology": "hw-tree",
        "network_audit": "hw-net",
        "network_hardware_dissect": "hw-dissect",
        "network_connections": "net-conns",
        "driver_audit": "driver-audit",
        "service_audit": "service-audit",
        "device_driver_intelligence": "dev-classes dev-info dev-list dev-match dev-search",
        "process_resource_audit": "file-locks proc-info proc-list proc-modules proc-search sys-perf",
        "profile_process": "proc-profile process-profile leak-audit",
        "etw_audit": "etw-audit",
        "dmp_inspect": "dmp-inspect",
        "crash_rca": "crash-rca",
    },
    "analysis": {
        "inspect_binary": "inspect",
        "sensory_audit": "sense sensory-audit",
        "evidence_graph": "evidence-graph",
        "fuse_evidence": "fuse-evidence",
        "list_capabilities": "capabilities",
        "inspect_slack_space": "inspect-slack overlay-inspect slack-audit",
        "python_bytecode": "py-bytecode py-dissect",
        "pe_deep_forensics": "pe-forensics",
        "scan_hybrid": "scan-hybrid",
        "wsp_audit": "wsp-audit",
    },
    "other": {
        "dump_bytes": "dump",
        "deobfuscate_binary": "deobfuscate",
        "match_functions": "match match-functions",
        "patch_binary": "patch-binary",
        "patch_weights": "patch-weights",
        "match_pcode": "match-pcode",
        "deobfuscate_pcode": "deobfuscate-pcode",
        "ghidra_analyze": "ghidra-analyze",
        "ghidra_headless": "ghidra-headless",
        "ghidra_live_bridge": "ghidra-bridge",
        "ghidra_call_graph": "ghidra-callgraph",
        "ghidra_data_flow": "ghidra-dataflow",
        "ghidra_similar_functions": "ghidra-similar",
        "vad_inspect": "vad-inspect",
        "memory_scan": "mem-scan",
        "pointer_scan": "pointer-scan",
        "struct_dissect": "dissect-struct",
        "cpython_memory_forensics": "py-mem-inspect",
    },
}
COMMANDS = {alias: "bintra_" + name for group in GROUPS.values()
            for name, aliases in group.items() for alias in aliases.split()}


def selected_tools():
    if os.getenv("BINTRA_REPORT_VERSION") != "1":
        return frozenset()
    names = os.getenv("BINTRA_REPORT_GROUPS", "all").strip()
    groups = GROUPS if names == "all" else [g.strip() for g in names.split(",")]
    if any(g not in GROUPS for g in groups):
        raise ValueError("Unknown BINTRA_REPORT_GROUPS. Expected all or a comma-separated subset of " + ", ".join(GROUPS))
    return frozenset("bintra_" + name for group in groups for name in GROUPS[group])
