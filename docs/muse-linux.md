# BINTRA Muse on Linux

Use a separate environment in the bintra-muse checkout. The stable wheel and this branch currently share version 1.3.0. Record the Git revision with every comparison.

```sh
git switch bintra-muse
git rev-parse HEAD
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e . 'pytest>=8,<10'
bintra sys-perf --format json
bintra proc-list --limit 10 --format json
python -m pytest tests -q -rs
```

Run as a regular user. Linux reads the visible procfs namespace. Missing permissions and container boundaries limit coverage. A single performance snapshot supports Linux. The multi-sample Windows telemetry path still requires 64-bit Windows.

- CPU ticks exclude duplicate guest counters. Unavailable CPU and uptime measurements return null. Inconsistent physical memory counters return an error.
- On Linux the compatibility field commit_mb represents VmSize, the process virtual address space. It cannot measure actual commit charge. File descriptor counts can be unavailable.
- Socket counts follow the PID filter. Check inaccessible_process_count, truncated_sources and unavailable_tables before interpreting zero results. Each internet table has an 8192-row cap. The Unix table has a 16384-row cap and returns at most 256 named examples.
- BINTRA_MODEL_IR=1 enables a compact MCP view. Omitted empty fields and descriptive strings make it unsuitable as a complete archival record. The MCP isError flag is evaluated before compact encoding. Existing s or s_raw fields take precedence over status abbreviation.
- For update checks, specify --branch bintra-muse explicitly. The default remains main. A missing explicit revision aborts a checkout update.

Windows and Ubuntu CI run on pushes to this branch. A missing external client, Linux compiler or host feature may skip individual tests. Inspect the job results before attributing coverage.

## Candidates for the stable line

Port the explicit update target checks and the MCP error-preservation regression first. Keep Linux procfs collectors behind platform dispatch. Evaluate the compact model view separately against the stable reporting contract before enabling it by default.
