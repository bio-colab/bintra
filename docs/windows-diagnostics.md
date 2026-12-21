# Windows diagnostic results

## Targeted queries

Use these commands for small responses in PowerShell.

```powershell
bintra inspect --file "$env:SystemRoot\System32\cmd.exe" --fields file_size modified_utc sha256
bintra proc-info --pid $PID --fields process_id executable_name --format json
bintra dev-classes --class-filter DiskDrive --format json
```

The same field names work in a nonempty MCP `fields` array and in the
Python methods `BinaryFormatInspector.inspect` and
`TaskManagerInspector.get_process_details`. Omit `fields` to keep full reports.

- `bintra_inspect_binary` accepts `file_size`, `created_utc`, `modified_utc`
  and `sha256`. Times are ISO 8601 UTC. Creation time is null when unavailable.
  Selection skips deep parsing and signature verification. The security
  scope may still read the target to establish its integrity baseline.
  The Windows environment report includes timestamps at `os.file_metadata`.
- `bintra_process_resource_audit` with `action=audit_process` accepts
  `process_id`, `parent_process_id`, `executable_name` and `thread_count`.
  These fields come from a single process snapshot. The response retains
  `status` and any errors.
- `bintra_device_driver_intelligence` with `action=device_classes` applies
  `class_filter` (case-insensitive substring) and `problems_only` before
  computing counts. The CLI also accepts `--problems-only`.
- `bintra_service_audit` with a nonempty `service_name_filter` returns
  `start_type` and `start_type_code` for matching services. Null values
  mean the configuration query was unavailable. Use `state` for runtime status.

## Interpreting Windows evidence

- For a CLR image, resolve-deps reports direct AssemblyRef names and versions in
  managed.references. The local scan checks sibling DLLs in the application
  directory, including machine type and AnyCPU. A local candidate is a match
  on selected metadata only. Absence from this directory does not establish a
  runtime failure. Framework assemblies may resolve elsewhere. GAC lookup,
  redirects, culture, strong-name validation and transitive binding are outside
  this check. Unsupported or malformed metadata yields an unavailable report.
  The managed scan accepts compressed metadata tables, up to 16 MiB of
  metadata, 512 references and 64 MiB of local candidate files.
- The native verdict remains separate from managed binding. Expect
  MANAGED_BINDING_UNVERIFIED or LOCAL_MANAGED_ARCHITECTURE_MISMATCH for
  managed targets unless a native dependency failure already takes precedence.
- In PE comparisons, structural_similarity covers sections and imports.
  For different managed images pe_semantic_similarity is null. The optional
  integer comparison below is independent of this score. A missing function
  sample gives a null mean cosine.
  Behavioral equivalence cannot be inferred from a structure score.
- For compact MCP responses pass imports_only=true to bintra_inspect_binary
  or local_port to bintra_network_connections. Counts reflect the filter.
  For audit_process request window_classes in fields to see class names for
  the specified PID on the current desktop. Titles and text are excluded.
  Request image_path for the executable path alone, which may be null
  when the process cannot be queried.
- For bintra_etw_capture inspect observation.native_event_count separately
  from module_snapshot_count. A fallback snapshot is evidence of loaded
  modules at sampling time. It cannot establish their exact load time.

## File users

The file-lock inspector first requests a Windows Restart Manager session. If
RmStartSession returns error 29, BINTRA tries a metadata-only query for process
IDs using the file. This fallback does not start, close or restart applications.

- Check `audit_method` to distinguish `WINDOWS_FILE_USER_PIDS` from
  `WINDOWS_RESTART_MANAGER_AND_TOOLHELP32`.
- The fallback keeps the native error in `restart_manager_error`. It reports
  `FILE_USER_PID` and leaves `has_restart_manager_handle` false.
- For compatibility, `is_locked` includes observed use. A reader can permit
  sharing. A PID alone cannot establish an exclusive lock. The evidence graph
  records such a reference as `FILE_IN_USE_BY`.
- `readable` reports whether a shared read open succeeded at probe time.
  A null or absent value means there is no result. An open probe cannot
  guarantee access to every byte range. A sharing violation (Win32 32)
  can occur during MCP target registration. In that case inspect the
  structured error for `winerror` and `error_category` before interpreting
  any missing process information. Access denied (5) is a separate condition.
- The native query depends on OS and filesystem support. If it also fails,
  check `fallback_error`. The report omits `is_locked` when the state is unknown.
  Treat the PID list as an observation at the time of the query.

## Headless Ghidra

Use a compatible JDK and set `GHIDRA_INSTALL_DIR` to the Ghidra installation.
On Windows the built-in Java bridge can be compiled in a temporary directory
inside the project workspace. The launcher passes the resulting class to
Ghidra's precompiled script loader. Custom scripts keep their own loader.

The launcher reads `JAVA_HOME` first. In a virtual environment, if that variable
is absent, it can read an absolute JDK directory from `bintra-java-home.txt`
beside `pyvenv.cfg`. Configure only a trusted local JDK. The launcher uses the
virtual environment interpreter for the Python analysis step.

Run `bintra ghidra-headless --binary target.exe --max-cpu 2` for a read-only
analysis. Use a workspace without dot-prefixed directory components.

- `bridge_completed` indicates that the built-in bridge received a plan.
- `precompiled_bridge` identifies the class loader path.
- `analysis_warnings` preserves warnings for other Ghidra scripts. A completed
  bridge can still have a `partial_success` report. Inspect `compiler_log`,
  `stdout` and `stderr` in the CLI JSON for details.
- A failed script, failed process or timeout still returns a nonzero exit code.
  Verify `project_cleaned` when using the default transient project.

## Static integer predictions for managed console programs

```powershell
bintra diff-binaries --baseline .\left.exe --target .\right.exe --integer-inputs 0 3 -2
```

For MCP, pass `integer_inputs` to `bintra_binary_diff` in PE mode. Supply
1 to 64 signed 32-bit integers. Omit this option to preserve the previous
comparison. Use the full response when checking all inputs, since compact
views can truncate arrays.

Read `behavior` under `data` for report v1 or at the top level for legacy
JSON. If `status` is `predicted`, the first row of `outputs` belongs to the
baseline. The second row belongs to the target. Each column corresponds to
one value in `inputs`. The list `different_inputs` records where the two
predictions differ. The tool never loads or runs the target assemblies.

The model assumes normal .NET Framework binding and one decimal Int32
argument. It reads a restricted CIL entry point and models one Int32 output
per input. Supported operations include unchecked integer arithmetic, signed
division and remainder, bitwise logic, shifts, bounded branches, locals,
loops, Int32 vectors and rectangular two-dimensional arrays. The reader
checks metadata, type references and call signatures. Unknown calls, checked
arithmetic, invalid access, arithmetic traps and budget exhaustion suppress
the prediction for the whole comparison. A changed digest invalidates it.

Limits per method are 4096 code bytes, 32 locals and 64 stack slots. Each
input allows 16384 instruction steps and 16384 array allocation units
(one unit per array plus one per element). These are analysis limits.

P-code cosine scores measure vector similarity. The compatibility flag
`is_semantic_match` denotes a structural candidate with matching opcode
and operand signatures. It never establishes behavioral equivalence.
An unsupported instruction or incomplete identity should be investigated
before relying on an inferred equivalence.

These are derived values for the supplied inputs. They do not verify
runtime binding, side effects, startup success or equivalence for other
inputs. The report can retain partial coverage for unknown semantic
similarity even when all requested integer results are available.

## Optional evidence assessment

Use `hw-audit --history-days 30 --assess-evidence` or
`fuse-evidence --binary sample.exe --assess-evidence`. The existing
`bintra_hardware_audit` and `bintra_fuse_evidence` tools accept the boolean
`assess_evidence`. Omit it to retain the previous response. The assessment
uses existing results only. History and battery data still require explicit
selection. It does not change graph edges, trust scores, provenance quarantine
or PnP health.

In JSON, `assessment.version` is 1. Read each claim independently.

- `source_reliability` is per source. F means there is no documented track
  record. Only a trusted in-process caller of the assessment helpers can
  supply case-specific A through F ratings with reasons. Ratings are never
  inferred from input metadata or tool success.
- `information_credibility` uses a conservative subset of the Admiralty
  scale. 1 requires equal values from multiple known independent origins.
  2 marks a direct observation from one complete origin. 3 marks an
  inference from one complete origin. 6 means the information cannot be
  assessed. Read `basis` to distinguish a conflict from missing information.
  This version does not assign grades 4 or 5 or compute a combined score.
- `lineage` maps reporting sources to acquisition families. These identifiers
  are local to a claim and its assessment window. Only collectors that can
  establish independent acquisition may assign different origin IDs.
  A PE inspection and a Ghidra digest for that file share one origin.
  Ghidra quarantine applies to the export even if the PE digest is known.
- Registry instances and historical USB parents are separate observations.
  Neither establishes a physical device count. A power-event pair does not
  establish the cause of shutdown. Gaps and alternatives are not facts.

Run `python benchmarks/evidence_assessment.py` to check replay invariance
and measure the optional processing cost on a fixed synthetic graph.

## Optional Windows evidence

| CLI | MCP tool | Additional arguments |
| --- | --- | --- |
| `hw-audit --storage --battery --history-days 30` | `bintra_hardware_audit` | `{"storage":true,"battery":true,"history_days":30}` |
| `hw-audit --history-days 0 --timeline` | `bintra_hardware_audit` | `{"history_days":0,"timeline":true}` |
| `net-conns --udp --local-port 53` | `bintra_network_connections` | `{"udp":true,"local_port":53}` |

Both interfaces use the same collectors. The default live audit skips
external commands. Storage uses metadata IOCTLs and reports partial coverage
when the physical inventory cannot be verified. PnP health only covers PnP.
The battery section uses a temporary powercfg XML report. Health is the
ratio of full to design capacity. Zero cycles is a raw firmware reading.
The capacity history covers the system and can span battery replacements.

History uses wevtutil XML for Partition/Diagnostic, WLAN-AutoConfig and
System. A window of zero requests retained records. Each channel returns
at most 5000 matching records before USB bus filtering. Check truncated
and status per source. USBSTOR is a current registry snapshot independent
of the event window. References are local to one report. Serial matches
are candidates only. Parent groups cannot establish a physical count.
History omits raw serials and SSIDs. Explicit storage output includes
disk identifiers and network output includes addresses.

Request timeline for individual UTC event records in JSON. It defaults
to 30 days. A preceding boot link denotes ordering within the observed
records. Kernel-Power 41 and EventLog 6008 within 120 seconds support a
probable unexpected shutdown. Neither record establishes its cause.
UDP endpoints come from GetExtendedUdpTable with the same PID and local
port filters as TCP. TCP totals exclude UDP. An unavailable address
family makes UDP coverage partial. If both fail, the total is null.

## Live system telemetry

```powershell
bintra sys-perf --samples 6 --interval-ms 1000 --format json
bintra sys-perf --samples 3 --interval-ms 500 --pid $PID --file-path "$PSHOME\pwsh.exe" --format json
```

MCP uses `bintra_process_resource_audit` with
`{"action":"system_performance","samples":6,"interval_ms":1000}`.
Optional `pid` selects memory region metadata and `file_path` selects one
local fixed-disk file. Both leave the process list system-wide.
Without sampling arguments the existing one-shot overview is unchanged.
Live samples require a 64-bit Windows process. Request 2–20 snapshots,
100–5000 ms apart, with a maximum scheduled delay of 30 seconds. Collection
time can increase the interval. A baseline plus five updates gives five
timeline entries. No background service or stored monitoring history is used.

* Wall timestamps are UTC. Deltas use a monotonic clock. The detailed
  process list, groups and endpoint links describe the final interval.
  Each interval reports system use, physical disk and interface deltas,
  top CPU consumers, process arrivals and departures, and endpoint changes.
  The linked endpoint detail is capped at 1000 rows and each direction
  of changes at 50 rows per interval. Truncation is explicit.
* The process identity combines PID and creation time in Windows ticks.
  A parent with a newer creation time is rejected. Network, region and file
  observations require a matching identity on both sides of collection.
  Short-lived activity between snapshots can be missed. An endpoint change
  can represent a state transition. A file user does not prove a write.
* CPU percentages are normalized by logical processor count. Image groups
  combine same-named executables, which may come from different paths.
  Working sets can count shared pages more than once. Process transfer
  bytes include non-disk I/O. Physical disk counters are separate.
* Region changes compare base address, size, state and protection. No
  process memory contents or addresses are returned by this mode.
  A nonzero change does not establish a change in the data stored there.
* Findings flag less than 5% free space on fixed volumes or three
  consecutive readings of at least 90% CPU or RAM. These thresholds are
  observations, not a diagnosis of the cause.
* Process list and search can recover working set, commit, handle count
  and session from SystemProcessInformation if direct queries fail.
  The original open error remains visible. This fallback does not grant
  access to memory contents or imply that all optional fields are known.

## Local network evidence

```powershell
bintra net-conns --udp --owners --dns --neighbors --traffic-ms 1000
bintra net-conns --history-days 30 --timeline --assess-evidence
```

All additions are opt-in. The MCP equivalent uses
`bintra_network_connections` with `udp`, `owners`, `dns`, `neighbors`,
`traffic_ms`, `history_days`, `timeline` and `assess_evidence`.
Use JSON for the complete result. Markdown summarizes the optional sections.

* PID and local-port filters apply to endpoints, owner names and DNS
  candidates. Routes, neighbors, counters and retained events cover the host.
  Snapshots are sequential. PID reuse and short-lived connections can leave
  missing or ambiguous names.
* Neighbor rows are unicast link-layer records from the IPv4 and IPv6
  caches. A route with prefix length zero identifies a candidate gateway
  on the same interface. A stale row does not establish current presence.
  Link addresses cannot determine the number of physical devices.
* Traffic sampling takes 100–5000 ms. GetIfTable2 measures active interface
  octets, excluding loopback and filter interfaces. Rates are bytes per
  second. Virtual and physical interfaces may observe overlapping traffic.
  No host sum or per-process attribution is inferred. Resets, disappearing
  interfaces and missing baselines reduce coverage.
* DNS reads the existing ipconfig cache without queries. Only matching
  A/AAAA names are returned. The parser recognizes English field labels.
  An empty or unrecognized cache yields no_evidence. An address match cannot
  establish which process resolved a name or which site it used.
* Timeline defaults to 30 days. Zero requests retained history. Limits are
  5000 recent selected WLAN events and 1000 per other selected channel.
  Inspect per-source status and truncation. Firewall events concern policy,
  not observed packet delivery. Session events can be local.
* Wi-Fi links identify the nearest same-kind NetworkProfile record within
  ten seconds. PowerShell and WinRM candidates require a shared nonzero
  activity or related activity identifier. Up to eight candidate record
  IDs are shown per PowerShell event. No match establishes execution.
  The output excludes script text, event payloads, SSIDs and activity GUIDs.
  Explicit live sections can expose IPs, link addresses, executable names
  and cached DNS names. No capture, probing or logging changes are requested.

## Windows platform observations

```powershell
bintra driver-audit --limit 50 --offset 0
bintra driver-audit --driver-name-filter audio --limit 10
bintra hw-audit --boot --firmware --acpi --assess-evidence
```

The hardware flags are independent and off by default. MCP accepts
`boot`, `firmware` and `acpi` on `bintra_hardware_audit`. Assessment
uses only the observations already requested.

* `boot` reads the Windows firmware mode, OS volume extents and disk
  layout. Only a single extent is mapped. On GPT, the EFI system partition
  count uses partition types on that disk. The active system partition
  may be elsewhere. No raw sectors or EFI variables are queried.
* Secure Boot capability and enablement come from the kernel's
  SystemSecureBootInformation response. The registry indicator is
  compared separately. These observations share a Windows boot origin.
  A mismatch produces partial coverage. A disabled flag describes policy
  state and does not establish tampering. Null means unknown.
* For UEFI, WinVerifyTrust checks embedded Authenticode signatures on
  the Windows directory copies of `Boot\EFI\bootmgfw.efi` and
  `System32\winload.efi`. This uses cached trust data without revocation
  checks or catalog fallback. The checker does not mount the ESP, execute
  images, identify the running loader or evaluate the firmware trust policy.
  `boot_chain_attested` remains null even if both checks succeed.
* `firmware` reads the SMBIOS structure inventory and six BIOS, system
  and board fields. Serial numbers, UUIDs and raw tables are excluded.
  Registry agreement has a shared origin. A mismatch alone cannot
  identify the cause or establish tampering.
* `acpi` counts table instances. Checksum validation covers selected
  signatures only. Windows returns the first instance for duplicate
  signatures. Other signatures, including MSDM and SLIC, are listed
  without requesting their contents. Partial coverage includes unchecked
  tables. Only `bad_checksum` indicates a computed checksum mismatch.
  `checked_instances` includes both valid and invalid sums. Together
  with the three disjoint `unchecked` counters (inventory-only instances,
  extra copies of selected signatures, and unavailable first instances)
  it accounts for the entire inventory. An invalid header counts as
  unavailable. No table payloads are emitted or interpreted as code.

These user-mode queries do not attest the boot chain, verify firmware
authenticity or load a kernel driver.

Use `limit` (1–256), `offset` (zero-based), and `driver_name_filter`
on `bintra_driver_audit`. Follow `next_offset` until null. Each page
queries a fresh inventory sorted by name and path. Changes between calls
can move rows. The default unfiltered response retains the ten-row sample.
`unresolved_files` covers all matching rows before pagination. It counts
paths that could not be confirmed, including paths absent at query time.
Restricted enumeration returns unavailable or partial coverage.

Process list and search results use null for unavailable numeric telemetry.
`telemetry_counts` summarizes the returned rows. A successful process
snapshot can have partial telemetry coverage. Session zero is a valid value.
