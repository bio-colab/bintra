---
name: bintra-windows-troubleshooter
description: Diagnose and resolve Windows application crashes (0xc0000005 Access Violations), identify file locks via Windows Restart Manager, inspect MiniDump (.dmp) crash dumps, resolve missing DLL dependencies, and troubleshoot PnP device driver conflicts (CM_PROB_*) using Bintra.
metadata:
  framework: bintra
  version: "1.3.0"
  tier: windows-system-forensics
---

# Bintra: Windows System Forensics & Troubleshooting Skill

Use this skill whenever a user reports that a Windows program is crashing, freezing, failing to start, locked by a mystery process, or suffering from driver/dependency conflicts.

---

## 1. When to Activate This Skill

Activate this skill when the user asks:
- *"Why is this desktop application crashing on launch?"*
- *"I am getting error `0xc0000005` (Access Violation). What does it mean and where is it crashing?"*
- *"This file / DLL is locked and cannot be replaced or deleted. Which process is locking it?"*
- *"Check this crash dump (`.dmp`) file."*
- *"Why can't Windows find this DLL or API-Set (`api-ms-win-*`)?"*
- *"Why is this device driver failing with Code 43, Code 10, or Code 28?"*
- *"Show me which processes are currently hosting `d3d11.dll` or `app_plugin64.dll`."*

---

## 2. Operational Troubleshooting Matrix

```mermaid
flowchart TD
    Issue{Observed Issue?}
    
    Issue -->|File Locked / In Use| LockFlow[Check file users and query source]
    Issue -->|Crash / Exception / 0xc0000005| CrashFlow[MiniDump & WER Access Violation Analysis]
    Issue -->|Missing DLL / Won't Launch| DepFlow[DLL Search Order & API-Set Resolution]
    Issue -->|Driver / Hardware Failure| DevFlow[PnP Problem Code & Driver Store Match]
    
    subgraph LockFlow[File Lock Diagnosis]
        L1[Call bintra_process_resource_audit find_file_locks]
        L2[Identify Locking PID, AppName, ServiceName]
        L3[Categorize: Process Executing vs Module DLL vs Lock Handle]
    end
    
    subgraph CrashFlow[Crash Analysis]
        C1[Call bintra_dmp_inspect or bintra_inspect_crash_reports]
        C2[Parse ExceptionCode, Faulting Address, Thread Context]
        C3[Discriminate: NULL Pointer vs DEP Violation vs UAF]
        C4[Correlate with Binary RVA via bintra_correlate_failure_evidence]
    end
    
    subgraph DepFlow[Dependency Resolution]
        D1[Call bintra_resolve_dependencies on binary]
        D2[Evaluate Safe DLL Search Order & API-Sets]
        D3[Isolate missing exports or red-flag DLLs]
    end
    
    subgraph DevFlow[Device & Driver Diagnostics]
        V1[Call bintra_device_driver_intelligence or bintra_hardware_audit]
        V2[Evaluate CM_PROB_* codes & Hardware IDs]
        V3[Check Driver Rank and matching packages]
    end
```

---

## 3. Tool Invocations: MCP vs CLI

### Task A: Discovering File Locks (Without Killing Processes)

Check `audit_method` before interpreting the result. On Restart Manager startup error 29, `WINDOWS_FILE_USER_PIDS` can report shared readers. It retains `restart_manager_error`. A PID alone cannot prove an exclusive lock. An absent `is_locked` means unknown. See [Windows diagnostics](../../docs/windows-diagnostics.md).

**MCP Tool:**
```json
{
  "name": "bintra_process_resource_audit",
  "arguments": {
    "action": "find_file_locks",
    "file_path": "C:\\Program Files\\App\\resource.dll"
  }
}
```

**CLI Command:**
```powershell
bintra file-locks --file "C:\Program Files\App\resource.dll"
```

**Output Keys (`usage_breakdown` & `locking_processes`):**
- `is_locked`, `resource_state`, `usage_classifications`, `locking_processes_count`.
- Inside `usage_breakdown`: `is_actively_executing`, `is_loaded_as_dll`, `has_restart_manager_handle`, `has_exclusive_lock`.
- Inspect available process fields. Service names and restartability may be unavailable on the fallback path.

**All 8 Supported `bintra_process_resource_audit` Actions:**
- `find_file_locks` (requires `file_path`)
- `find_module_holders` (requires `module_query`; CLI: `bintra proc-modules --module <dll>`)
- `process_tree` (full running process inventory and parent-child hierarchy)
- `service_process_map` (maps running SCM services to host PIDs)
- `audit_process` (detailed process inspection for `pid`)
- `list_processes` (Task Manager process table; CLI: `bintra proc-list`)
- `search_processes` (keyword/PID search; CLI: `bintra proc-search --query <q>`)
- `system_performance` (Task Manager Performance metrics; CLI: `bintra sys-perf`)

---

### Task B: Finding Processes Hosting a Specific DLL

**MCP Tool:**
```json
{
  "name": "bintra_process_resource_audit",
  "arguments": {
    "action": "find_module_holders",
    "module_query": "d3d12.dll"
  }
}
```

**CLI Command:**
```powershell
bintra proc-modules --module d3d12.dll
```

---

### Task C: Diagnosing 0xc0000005 & MiniDump (.dmp) Crashes

**MCP Tool:**
```json
{
  "name": "bintra_dmp_inspect",
  "arguments": {
    "dmp_path": "C:\\Users\\User\\AppData\\Local\\CrashDumps\\app.exe.1234.dmp"
  }
}
```

**CLI Command:**
```powershell
bintra dmp-inspect --file "C:\path\to\crash.dmp"
```

**How to Interpret the Root Cause for the User (`exception_info`):**
- `exception_info.access_violation_details.is_null_pointer_dereference`: The app attempted to read/write address `< 0x10000` (e.g. `[rax+0x18]` where `rax=0`). Inspect `exception_info.access_violation_details.access_type` / `.operation` and `exception_info.exception_address`.
- `exception_info.access_violation_details.access_type` (and `.operation`): When `0xc0000005` shows `"EXECUTE"` on a non-executable address or unmapped/data page, invoke `bintra_crash_rca` (which inspects disassembly, registers, and VAD/protection semantics) to assess DEP or invalid branch faults via `root_cause_classification`.

---

### Task D: Auditing DLL Search Order & Missing Dependencies

**MCP Tool:**
```json
{
  "name": "bintra_resolve_dependencies",
  "arguments": {
    "file_path": "C:\\path\\to\\app.exe"
  }
}
```

**CLI Command:**
```powershell
# Supports positional path or --binary / --file, plus optional --app-dir for local Side-by-Side / app-directory search order
bintra resolve-deps --binary "C:\path\to\app.exe" [--app-dir "C:\path\to\app_dir"] [--format json|md]
```

Resolves required imported DLLs, handles `api-ms-win-*` API-Sets, and verifies if required export functions are present.

---

### Task E: Troubleshooting Drivers & Hardware Problem Codes

**MCP Tool:**
```json
{
  "name": "bintra_device_driver_intelligence",
  "arguments": {
    "action": "audit",
    "problems_only": true
  }
}
```

**CLI Command:**
```powershell
bintra dev-match --problems-only
```

Exposes PnP device instance IDs, active problem codes (`CM_PROB_FAILED_START`, `CM_PROB_CODE_43`), and candidate driver packages in Driver Store with `estimated_driver_rank` (`is_cryptographically_verified_whql: false`, heuristic INF match ranking rather than OS catalog signature verification).

---

### Task F: Correlating Failure Dossiers, Hardware/Network Topology & Deep OS Audits

- **Evidence Correlation & Causal Fusion:**
  ```powershell
  # Pass a JSON crash record (--crash-json) to diagnose; for raw .dmp files use triage, fuse-evidence, dmp-inspect, or crash-rca:
  bintra diagnose --binary "C:\path\to\app.exe" [--crash-json .\crash_record.json] [--ghidra-json .\pcode.json] [--format json|md]
  bintra evidence-graph --target "C:\path\to\app.exe" [--format json|mermaid]
  bintra fuse-evidence --binary "C:\path\to\app.exe" --dmp .\crash.dmp [--ghidra-json .\export.json] [--function <name>]
  bintra triage --file "C:\path\to\app.exe" [--dmp .\crash.dmp] [--format md --output .\workspace\triage.md]
  ```
  - `bintra_correlate_failure_evidence` (`diagnose`): Returns `verdict`, `severity`, `epistemic_classification` (`facts`, `observations`, `hypotheses`, `unknowns`), `root_cause_summary`, `binary_mapping`, `evidence_graph`, and `mermaid_diagram`.
  - `bintra_fuse_evidence` (`fuse-evidence`): Merges PE deep forensics, Crash RCA, and Ghidra graphs with SHA-256 provenance quarantine.
- **Registry, Hardware, Ports, Network, Device Manager, Drivers, Services, Signatures & Triage:**
  - `bintra_registry_audit`: `reg-audit [--domain <DOM>] [--binary <path>] [--format json|md]`, `reg-read --key <subkey> [--hive HKLM|HKCU|HKCR|HKU|HKCC] [--view dual|64|32|native] --format json`, `reg-search <query> --format json`, `reg-export --key <subkey> [--output <p.reg>] [--recursive]`, `reg-import <p.reg> [--diff] --format json` *(note: `reg-read`/`reg-search`/`reg-import` default to `--format md`)*.
  - `bintra_hardware_audit` (`hw-audit [--problems-only] [--class-filter <class>] [--storage]`), `bintra_hardware_topology` (`hw-tree [--bus <USB|PCI|ACPI>] [--problems-only] [--format tree|json|mermaid]`, defaults to `tree`), `bintra_port_audit` (`port-audit [--port <COM1>] [--type all|serial|parallel] [--no-modem-status]`).
  - `bintra_network_audit` (`hw-net [--virtual]`), `bintra_network_hardware_dissect` (`hw-dissect [keyword]`), `bintra_network_connections` (`net-conns [--pid <pid>]`).
  - `bintra_device_driver_intelligence` (`dev-match [--query <q>] [--class-filter <c>] [--problems-only]`, `dev-classes --format json`, `dev-list --format json`, `dev-search <q> --format json`, `dev-info <device> --format json`; Device Manager commands default to `--format md`).
  - `bintra_driver_audit` (`driver-audit`), `bintra_service_audit` (`service-audit`), `bintra process-mitigations --pid <pid>`.
  - `bintra_profile_process` (`proc-profile --pid <pid> [--samples 10] [--interval 0.2]`), `bintra_inspect_slack_space` (`slack-audit --file <path>`).
  - `sig-verify <file_path> [--no-catalog] [--verify-revocation] [--format json|md]` (also accepts `--file`/`-f`/`--binary`/`-b`/`--path`/`-p`/`--target`/`-t`; Authenticode & `.cat` catalog trust).
  - `sig-audit <dir_path> [--pattern *.sys] [--recursive] [--limit 100] [--format json|md]` (bulk directory signature triage).
  - `bintra_win_catalog_cmd` (`win-cmd [list | <command_id>]`).

> [!NOTE]
> **Platform Caveat:** All Windows NT introspection engines degrade fail-closed on non-Windows hosts (Linux/macOS CI), returning `status: "not_applicable"` with clear explanatory notes rather than raising platform errors.

## Hardware & Offline INF Driver Diagnostics
- `bintra hw-audit --problems-only --class-filter <class>` decodes `CM_PROB_*` codes across `PCI`, `USB`, `HDAUDIO`, `HID`, `ACPI`, `BLUETOOTH`, and `STORAGE` buses.
- `DriverPackageInventory.parse_offline_inf()` and `DriverMatcher.match_offline_device_to_infs()` evaluate Driver Rank (0–3) offline.
