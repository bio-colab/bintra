# BINTRA

**bintra-muse** is the Linux development branch based on 1.3.0. Its version number alone does not distinguish it from the stable Windows wheel. [Linux setup and compatibility](docs/muse-linux.md)

BINTRA inspects Windows PE files and combines static findings with optional evidence from Windows, crash dumps and Ghidra. It reports observations and possible explanations. Confirm a suspected cause against the application and its environment.

**[BINTRA 1.3.0](docs/releases/v1.3.0.md)** · Apache-2.0 · [Changes](CHANGELOG.md) · [Windows evidence](docs/windows-diagnostics.md) · [Static binary lab](benchmarks/binary_lab/README.md)

## Start locally on Windows

Run these commands in PowerShell from the repository root with Python 3.10 or newer. Installation requires NumPy ≥1.24 and Capstone ≥5.0. Use the same interpreter for installation and execution to avoid an older global command.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
$bintra = ".\.venv\Scripts\bintra.exe"
& $bintra capabilities
$target = "$env:SystemRoot\System32\cmd.exe"
& $bintra inspect --file $target
& $bintra triage --file $target --summary-only --format json
```

These examples read the target without launching or changing it. BINTRA can write local audit logs. Other workflows can create reports, caches, temporary projects or patched copies. See [SAFETY_POLICY.md](SAFETY_POLICY.md) and [SECURITY.md](SECURITY.md) before using operations that write data.

## Choose a workflow

| Question | Command or input | How to read the result |
|---|---|---|
| What does the file contain? | `inspect`, `scan-hybrid` | Imports, strings and packaging markers are clues. A Python DLL alone does not establish an embedded model. |
| Which checks ran? | `triage --file <path> --format json` | Inspect `stage_statuses`, `failed_stages` and `partial_stages`. Omit `--summary-only` to review details. |
| Who has the file open? | `file-locks --file <path>` | A reader may allow sharing. Check `audit_method` and errors before interpreting `is_locked`. |
| What evidence explains a crash? | Add `--dmp <dump>` to triage | Without a dump the crash stage is skipped. A missing input cannot rule out a fault. |
| How do I include Ghidra evidence? | Add `--ghidra <export>` to triage | Supply an existing export and inspect its provenance. Triage does not start Ghidra. |
| Did the bundled Java bridge run? | `ghidra-headless --binary <path> --format json` | Requires Ghidra and a compatible JDK. Check `bridge_completed`, `status`, `analysis_warnings` and `project_cleaned` even on exit 0. |
| What does a sensory score mean? | `sense --file <path>` | Some values are fixed or indicate availability. They are not measured accuracy. Without input the command uses example data. |

Native process and file queries depend on Windows permissions. A registered command in `capabilities` does not establish that the current machine supports it. See [Windows diagnostics](docs/windows-diagnostics.md) for the Restart Manager fallback and JDK setup.

## Interfaces

- `bintra` and `bintra-cli` share the [command registry](src/bintra_cli/registry.py). Its 89 names include aliases. Use `bintra <command> --help` for the accepted arguments.
- `bintra-mcp` or `bintra mcp` starts the stdio server. It registers 52 mediated reverse engineering and Windows diagnostic tools, 4 resources and 5 prompts. The [agent guide](AGENTS.md) lists the tools and command mappings.
- [analysis_orchestrator.py](src/analysis_orchestrator.py) coordinates triage for the CLI and MCP. For a shorter MCP result use `summary_only`. To omit work use the stage-specific skip options.
- [SCOPE.md](SCOPE.md) distinguishes supported binary analysis from archived weight experiments.

## Verification and further reading

Run `python -m pip install -e ".[dev]"` and `python -m pytest tests -q -rs`. The historical 440+ documentation threshold measures neither coverage nor diagnostic accuracy. See the [checkpoint](docs/releases/v1.3.0.md) for reproducible checks and limits.

- [Local evidence and open limitations (Arabic)](docs/verification.md)
- [Architecture (Arabic)](docs/architecture.md)
- [Runtime and crash analysis (Arabic)](docs/RUNTIME_TELEMETRY_AND_CRASH_ANALYSIS.md)
- [Remaining verification work (Arabic)](docs/ROADMAP.md)
- [Contributing](CONTRIBUTING.md)
