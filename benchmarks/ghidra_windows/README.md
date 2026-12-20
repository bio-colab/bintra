# Windows headless compatibility

This comparison measures function enumeration and four diagnostic categories.
It does not establish equivalent decompilation or test the interactive bridge.
Use a clean output folder with a native subdirectory and the same Ghidra, JDK,
sample paths and CPU limit for every route. Keep the samples in a fixed order.

1. Compile CompatibilityProbe.java with javac -proc:none against the installed
   Ghidra framework and Base jars into the native subdirectory. It only counts
   the program's internal functions and prints its input digest.
2. Run analyzeHeadless.bat with a unique temporary project per sample, -import,
   -max-cpu 2, -scriptPath pointing to the compiled probe directory,
   -postScript CompatibilityProbe.class and -deleteProject. Capture merged
   output as native/probe0.log, native/probe1.log and so on. Check exit codes.
3. Set BINTRA_REPORT_VERSION=1 and BINTRA_REPORT_GROUPS=all. Run ghidra-headless
   --binary SAMPLE --max-cpu 2 --format json and bintra_ghidra_headless via MCP
   with binary_path and max_cpu=2. Keep apply off and cleanup on. Store CLI JSON
   and MCP structuredContent as cli_case0.json and mcp_case0.json and so on.
4. Run python benchmarks/ghidra_windows/compare.py FOLDER SAMPLE0 SAMPLE1.
   The native digest is verified. The BINTRA reports are paired by index because
   the MCP summary does not include a target digest.

For the local Ghidra 12.2 run both routes used a process-local writable profile
(APPDATA, LOCALAPPDATA and Java user.home) and JDK 25 first on PATH.
The extracted count is the number of non-null HighFunction results. Its
denominator is what Ghidra enumerated, not a source-level function count.

## Live Bridge with PyGhidra

Use Python with the PyGhidra package and matching JPype wheel shipped with
Ghidra. Point GHIDRA_INSTALL_DIR at a readable local installation and JAVA_HOME
at the matching JDK. The output directory must already exist and be writable.

```powershell
python -B benchmarks/ghidra_windows/live.py workspace/phase9/live.json workspace/phase5/independent/Example0.exe workspace/phase6/trpad.exe
```

The test launches the Ghidra script provider in a headless PyGhidra process,
opens a disposable project for each input and starts a fresh loopback server
with a private marker and no queued operations. It checks RPC metadata against
the open program, waits for polling and cancels via Ghidra's timed monitor.
Registration is sampled within the 15-second heartbeat window. The test then
stops the server and checks marker cleanup. It tests neither GUI menu wiring
nor annotation writes. No bridge token is written to the results.
