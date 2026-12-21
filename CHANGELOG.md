# Changelog

All notable changes to **Bintra** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.3.0] - 2026-12-21

- Added read-only platform, network and sampled performance evidence with explicit coverage limits.
- Added raw grid comparison, bounded predicate summaries and executable-section checks. Entropy-only packing flags can return null.
- Standardized agent reports, expanded Ghidra preflight and added numerical, managed-code and synthetic binary regression checks.
- See [verification and migration notes](docs/releases/v1.3.0.md).

- Documented triage summary output, skipped stages and separate Python and framework indicators.
- Added a Windows file-user fallback for Restart Manager startup error 29 and preserved the native error.
- Added temporary compilation for the bundled Windows Ghidra bridge and distinguished bridge completion from other script warnings.
- Recorded [local verification and limitations](docs/verification.md). Historical release counts below refer to their own versions.

## [1.2.0] - 2026-11-30

Full release consolidating all architectural, reverse-engineering, orchestration, and security-kernel advances landed after `v1.0.0` (including the expanded 51-tool MCP platform and modular productionization passes).

### Added
- **Policy-Governed DAG Orchestration Engine (`src/orchestration/`):**
  - Bounded topological execution (`TaskOrchestrator`) with `ExecutionGuard` `TargetScope` propagation across worker threads, strict deadline rejection even for late-completing futures, cooperative per-attempt cancellation tokens (`threading.Event`), fallback activation, and bounded orphan worker caps (`DEFAULT_MAX_ORPHAN_MULTIPLIER`).
  - Persistent SQLite WAL execution state (`ExecutionStateStore`) with `PRAGMA busy_timeout=5000` prior to `journal_mode=WAL`, idempotency keys, attempt leases, fencing tokens, and checkpoint resume.
  - Resilience & telemetry primitives: `CircuitBreaker`, `FailureClassifier`, `RuntimeCapabilityProbe`, `ResourceAdmissionGate`, `ExecutionEventStream`, and structured `ExecutionEvidenceReceipt`.
- **Deep Reverse Engineering & Discoverability Surface (`51` MCP Tools):**
  - Expanded MCP server surface (`src/bintra_mcp/`) to **51 tools**, **4 read-only MCP resources**, and **5 workflow prompts**.
  - Added unified `bintra triage` (`bintra_triage_binary`, with `--summary-only` / `summary_only` payload compaction), `pe-forensics` (`bintra_pe_deep_forensics`), `diff-binaries` (`bintra_binary_diff`), `slack-audit` (`bintra_inspect_slack_space`), `proc-profile` (`bintra_profile_process`), `py-bytecode`, `py-mem-inspect`, `ghidra-callgraph`, `ghidra-dataflow`, `ghidra-similar`, `fuse-evidence`, `capabilities` (`bintra_list_capabilities`), and zero-dependency SQLite/JSONL `GhidraExportStore`.
- **Optional Cryptographic Trust Anchors:**
  - `BINTRA_AUDIT_HMAC_KEY`: HMAC-SHA256 authentication tags (`record_hmac`) across persistent audit segments, sealed archives, `.sealedcache.json`, tail sync, and in-memory journals — with strict fail-closed refusal (`AuditIntegrityError`) if signed records are verified without the key.
  - `BINTRA_PROVENANCE_HMAC_KEY`: Symmetric HMAC-SHA256 signing and verification of Ghidra export `.provenance.json` manifests and embedded `provenance_manifest` across `bintra_extract_pcode.py`, `BintraGhidraBridge.java`, and `BinaryTriageOrchestrator.verify_ghidra_export_provenance`.
- **Release & CI Infrastructure:**
  - Automated `ruff` (`F`/`E9`) lint gate, Python `3.10` / `3.11` / `3.12` Windows CI matrix, Ubuntu graceful-degradation CI, and wheel installation + entrypoint verification (`bintra`, `bintra-cli`, `bintra-mcp`).

### Changed
- **Modular CLI, MCP & Security Kernel Architecture:**
  - Refactored `cli.py` into a lazy command registry (`src/bintra_cli/registry.py`) and per-domain command modules (`src/bintra_cli/commands/*.py`) preserving fast CLI startup.
  - Split `mcp_server.py` into centralized metadata/config (`src/bintra_mcp/config.py`), schemas (`tool_schemas.py`), and 7 domain mixins (`src/bintra_mcp/tools/*.py`) with full MCP `2026-07-28` negotiation, `resultType`, cache hints, and cursor pagination.
  - Modularized `src/security/` into focused subsystems (`config.py`, `path_identity.py`, `target_scope.py`, `capability_registry.py`, `policy_engine.py`, `execution_guard.py`, `ghidra_guard.py`, `_audit_lock.py`, `_audit_storage.py`, `audit_logger.py`, `_win32.py`, `subprocess_broker.py`).
  - Expanded `PolicyEngine.policy_fingerprint()` to hash active `TargetScope`, `CapabilityRegistry.COMPONENT_CAPABILITIES`, MCP `TOOL_SECURITY_METADATA` / `SIDE_EFFECT_CAPABLE_TOOLS`, HMAC flags, audit segment thresholds, and `PROHIBITED_HAZARDS`.
- **Security & Documentation Alignment:**
  - Synchronized audit segment rotation defaults (`2` MiB via `BINTRA_AUDIT_SEGMENT_MB`) across implementation, `SECURITY.md`, and `SAFETY_POLICY.md`.
  - Documented the 528 automated tests across 43 suites and updated repository layout, skill metadata, and Windows 10 live verification guides.

### Fixed
- Closed subprocess mediation, CLI `--output` workspace scoping (`triage`, `ghidra-analyze`, weights/registry outputs), and side-effect MCP tool classification gaps.
- Prevented silent audit tamper rotation, enforced atomic `fsync` audit writes with truncation rollback, hardened sealed-segment verification with chain-bound `.sealedcache.json` commitments, and fixed handle-filtering and evidence-graph causal edge bugs.
- Aligned Ghidra dict Varnode serialization, Stream 16 memory-info parsing in MiniDump RCA, Windows UTF-8 stdio encoding, and cross-platform CI graceful degradation.

---

## [1.0.0] - 2026-11-11

Initial public Bintra release. See [docs/releases/v1.0.0.md](docs/releases/v1.0.0.md) for the archived release notes.
