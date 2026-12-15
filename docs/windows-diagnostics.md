# Windows diagnostic results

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
