# Security Policy

## Supported Versions

We actively provide security patches and bug remediation for the following versions of **Bintra**:

| Version | Supported          |
| ------- | ------------------ |
| 1.2.x   | :white_check_mark: |
| 1.1.x   | :white_check_mark: |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

---

## Safety Kernel Invariants & Mediated Exceptions

Bintra is engineered with a fail-closed **Reference Monitor (`ExecutionGuard`)**:
1. **Target Immutability:** Target binaries and neural model weights are strictly read-only reference artifacts. Any attempt to modify a target file in-place raises `TargetMutationError(TARGET_WRITE_FORBIDDEN)`.
2. **Workspace Isolation:** All patches and generated outputs must be directed to an authorized, distinct output path.
3. **Restricted Command Execution:** No unsanitized shell execution (`shell=True`) is permitted. Windows diagnostic commands are restricted to the pre-registered read-only `CommandCatalog` / `CommandExecutor`.
4. **Stack Balance Proprioception:** Binary instruction modifications check stack pointer alignment heuristically and recalculate the PE structural checksum.
5. **Audit Persistence & Degradation Contract:**
   - **Mutation commands** (`patch`, `patch-binary`, `patch-weights`, and confirmed `update --yes`) enforce strict fail-closed audit logging (`AuditLogger.set_strict_persistence(True)`, `rotate_on_corrupt=False`). If the hash-chained log cannot be initialized, verified, or written, execution aborts fail-closed (`AUDIT_INIT_FAILED` / `AuditPersistenceError`).
   - **Read-only / diagnostic commands** surface persistent audit initialization or write failures openly via `"audit_degraded": true`, `"audit_degraded_reason"`, and `stderr` warnings rather than degrading silently.
6. **Documented Architectural Exceptions (Outside Workspace / Catalog Broker):**
   - `bintra update --yes` invokes `git fetch` / `merge --ff-only` / `pull --ff-only` and `pip install` after validating branch/ref patterns and requiring explicit consent. This does not authenticate commit signatures.
   - `ghidra-bridge --daemon` spawns a detached background instance of `cli.py ghidra-bridge --start` using `sys.executable`; its optional system temp discovery marker (`.bintra_bridge.json`) is mediated under `Capability.TEMPDIR_MARKER_WRITE` and can be suppressed with `--no-temp-marker` / `publish_temp_marker: false`.
   - `ghidra-headless` launches the user's local Ghidra `analyzeHeadless` batch runner on explicit CLI/MCP invocation. The bundled Windows bridge may invoke the configured JDK compiler and write temporary class files. Use trusted scripts and a trusted JDK.
   - `AuditLogger` stores tamper-evident JSONL journals in `~/.bintra/logs/audit.jsonl` outside individual workspaces by design.
   - Once the active journal exceeds `BINTRA_AUDIT_SEGMENT_MB` (default `2` MiB, matching `DEFAULT_AUDIT_SEGMENT_MAX_BYTES = 2 * 1024 * 1024`; `0` disables) after a full successful verification, it is sealed to `audit.jsonl.sealed.<first>-<last>.jsonl` and the next segment continues the same chain (its first `prev_hash` is the sealed tail's `record_hash`). Both `AuditLogger.recover_chain_from_disk` (on startup) and `AuditLogger.verify_audit_chain` cryptographically verify every sealed archive segment sequentially from genesis (`seq 0`, `prev_hash '0'*64`) through the active journal on disk.
   - **Optional Cryptographic Trust Anchors (`BINTRA_AUDIT_HMAC_KEY`, `BINTRA_PROVENANCE_HMAC_KEY`):** When configured, audit records carry `record_hmac` (HMAC-SHA256) and Ghidra exports sign `<export>.provenance.json` / `provenance_manifest` with `hmac_sha256`. Verification refuses downgrade fail-closed if signed `record_hmac` records (disk, sealed cache, tail, or memory journal) are inspected without `BINTRA_AUDIT_HMAC_KEY`, and `PolicyEngine.policy_fingerprint()` binds active workspace/target scope, capability matrix, MCP tool classification, HMAC flags, segment threshold, and prohibited hazards.
   - `FileUsageInspector` queries Windows Restart Manager (`RstrtMgr.dll`) and may open target paths with non-writing shared probe flags when checking exclusive locks. On session start error 29 a metadata query may identify file users. Shared readers are not proof of an exclusive lock. See [Windows diagnostics](docs/windows-diagnostics.md).

---

## Reporting a Vulnerability

If you discover a security vulnerability or bypass of the safety kernel within Bintra:
1. **Do NOT open a public issue.**
2. Report the vulnerability privately via **GitHub Security Advisories** or email `security@bio-colab.org`.
3. Provide:
   - A description of the vulnerability and potential impact.
   - Exact steps or script to reproduce the bypass.
   - Affected Windows version and environment.

### Disclosure Policy & Response Timeline
- **Initial Acknowledgment:** Within 48 hours of receipt.
- **Triage & Assessment:** Within 5 business days.
- **Fix & Public Advisory:** Coordinated release once a verified remediation patch is developed and verified against the regression test suite.
