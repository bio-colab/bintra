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
argument. It recognizes small, straight-line CIL entry points with a tiny
method header, `Int32.Parse(args[0])`, constants, unchecked addition,
subtraction, multiplication, negation and one `Console.WriteLine(Int32)`.
The reader checks metadata, type references and call signatures. Unsupported
methods, branches, checked arithmetic and unknown calls produce no output
predictions. A changed input digest invalidates the comparison.

These are derived values for the supplied inputs. They do not verify
runtime binding, side effects, startup success or equivalence for other
inputs. The report can retain partial coverage for unknown semantic
similarity even when all requested integer results are available.
