---
name: Linux Diagnostic / Platform Issue
about: Report a failure in Linux procfs/sysfs inspection, ELF analysis, command fallbacks, or tracing probes
title: "[LINUX-DIAG] "
labels: ["linux", "diagnostics"]
assignees: ''
---

**Diagnostic Domain**
- [ ] Process Inventory / Performance Counters (`/proc/stat`, `/proc/meminfo`, `/proc/<pid>`)
- [ ] Multi-Sample Live Telemetry (`live_telemetry.py`)
- [ ] Network Adapters & Socket Tables (`/sys/class/net`, `getifaddrs`, `/proc/net/*`)
- [ ] System Event Logs (`journalctl` / `/var/log/*`)
- [ ] Command Catalog Fallbacks (`lsmod` / `/proc/modules`, `systemctl`)
- [ ] Tracing Capability Probe (`tracefs`, `perf`, `strace`, `bpftrace`)
- [ ] CPython Memory Forensics (3.11 / 3.12+ layouts)
- [ ] ELF / Binary Analysis

**System Environment**
- Distro & Kernel: (Run `uname -a`)
- Python Version: (Run `python3 --version`)
- Git Revision: (Run `git rev-parse --short HEAD`)
- Container / Sandbox: Yes / No
- Privilege Level: Regular user / Root

**Observed Symptom**
Describe the unexpected error, missing fallback, incorrect metric, or `unsupported` vs `error` mismatch.

**Diagnostic Command Output**
```sh
bintra sys-perf --format json
bintra proc-list --limit 5 --format json
```
*Output JSON:*
```json
[paste JSON output here]
```
