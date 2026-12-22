# -*- coding: utf-8 -*-
"""
Bintra Unified Binary Triage & Cross-Domain Evidence Orchestrator.

Connects Bintra's isolated static, digital-trust, obfuscation, crash-RCA,
and Ghidra analysis engines into one reusable, fail-closed, evidence-honest
pipeline shared by both the CLI (`bintra triage`) and MCP (`bintra_triage_binary`).

Design invariants:
  - Strictly read-only on target binaries (mediated via ExecutionGuard).
  - Explicit per-stage status reporting (never hides stage failures as empty data).
  - Epistemic separation between observed facts, heuristic indicators, and unknowns.
  - Zero external dependencies beyond Bintra's existing core modules.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from security import Capability, ExecutionGuard, PathIdentity, SecurityViolationError
from orchestration import (
    TaskGraph,
    TaskOrchestrator,
    TaskStep,
    compute_policy_fingerprint,
)


def summarize_triage(report: Dict[str, Any]) -> Dict[str, Any]:
    """Reduce artifact details without discarding stage results or provenance."""
    data = dict(report)
    artifacts = data.get("artifacts")
    if isinstance(artifacts, dict):
        condensed_arts = {}
        for art_key, art_val in artifacts.items():
            if art_val is None:
                continue
            if isinstance(art_val, dict):
                condensed_arts[art_key] = {
                    k: v for k, v in art_val.items()
                    if k in ("status", "format", "architecture", "trust_status", "is_verified", "has_trailing_slack", "slack_type", "is_hybrid_binary", "embedded_logic_assets_count")
                } or {"present": True}
            else:
                condensed_arts[art_key] = {"present": True}
        data["artifacts"] = condensed_arts
    eg = data.get("evidence_graph")
    if isinstance(eg, dict) and ("nodes" in eg or "edges" in eg):
        data["evidence_graph"] = {
            "total_nodes": eg.get("total_nodes", len(eg.get("nodes") or [])),
            "total_edges": eg.get("total_edges", len(eg.get("edges") or [])),
            "summary_omitted": True,
        }

    return data


class BinaryTriageOrchestrator:
    """
    Coordinates PE inspection, PE deep forensics (.pdata/RTTI/PDB),
    Authenticode/Catalog signature intelligence, obfuscation triage,
    optional MiniDump crash RCA, optional Ghidra call-graph/data-flow,
    and unified EvidenceGraph fusion.
    """

    @classmethod
    def _build_triage_graph(
        cls,
        *,
        can_path: str,
        dmp_path: Optional[str],
        ghidra_export_path: Optional[str],
        include_deobfuscation: bool,
        include_sensory: bool,
        include_hybrid_scan: bool,
    ) -> TaskGraph:
        steps: List[TaskStep] = [
            TaskStep(
                step_id="binary_inspection",
                operation="triage_binary_inspection",
                handler_key="binary_inspection",
                required_capability=Capability.FILE_READ.value,
                access_mode="READ",
                metadata={"component": "analysis_orchestrator", "target": can_path},
            ),
            TaskStep(
                step_id="pe_deep_forensics",
                operation="triage_pe_deep_forensics",
                handler_key="pe_deep_forensics",
                required_capability=Capability.FILE_READ.value,
                access_mode="READ",
                metadata={"component": "analysis_orchestrator", "target": can_path},
            ),
            TaskStep(
                step_id="signature_intelligence",
                operation="triage_signature_intelligence",
                handler_key="signature_intelligence",
                required_capability=Capability.FILE_READ.value,
                access_mode="READ",
                metadata={"component": "analysis_orchestrator", "target": can_path},
            ),
            TaskStep(
                step_id="slack_and_overlay",
                operation="triage_slack_and_overlay",
                handler_key="slack_and_overlay",
                depends_on=("pe_deep_forensics",),
                required_capability=Capability.FILE_READ.value,
                access_mode="READ",
                metadata={"component": "analysis_orchestrator", "target": can_path},
            ),
        ]
        if include_deobfuscation:
            steps.append(
                TaskStep(
                    step_id="deobfuscation",
                    operation="triage_deobfuscation",
                    handler_key="deobfuscation",
                    depends_on=("binary_inspection",),
                    required_capability=Capability.FILE_READ.value,
                    access_mode="READ",
                    metadata={"component": "analysis_orchestrator", "target": can_path},
                )
            )
        if include_sensory:
            steps.append(
                TaskStep(
                    step_id="sensory_perception",
                    operation="triage_sensory_perception",
                    handler_key="sensory_perception",
                    depends_on=("binary_inspection", "embedded_ai_scan") if include_hybrid_scan else ("binary_inspection",),
                    required_capability=Capability.FILE_READ.value,
                    access_mode="READ",
                    metadata={"component": "analysis_orchestrator", "target": can_path},
                )
            )
        if include_hybrid_scan:
            steps.append(
                TaskStep(
                    step_id="embedded_ai_scan",
                    operation="triage_embedded_ai_scan",
                    handler_key="embedded_ai_scan",
                    required_capability=Capability.FILE_READ.value,
                    access_mode="READ",
                    metadata={"component": "analysis_orchestrator", "target": can_path},
                )
            )
        if dmp_path:
            steps.append(
                TaskStep(
                    step_id="crash_rca",
                    operation="triage_crash_rca",
                    handler_key="crash_rca",
                    required_capability=Capability.MINIDUMP_READ.value,
                    access_mode="READ",
                    metadata={"component": "analysis_orchestrator", "target": dmp_path},
                )
            )
        if ghidra_export_path:
            steps.append(
                TaskStep(
                    step_id="ghidra_analysis",
                    operation="triage_ghidra_analysis",
                    handler_key="ghidra_analysis",
                    depends_on=("crash_rca",) if dmp_path else (),
                    required_capability=Capability.FILE_READ.value,
                    access_mode="READ",
                    metadata={"component": "analysis_orchestrator", "target": ghidra_export_path},
                )
            )

        fusion_deps = tuple(s.step_id for s in steps)
        steps.append(
            TaskStep(
                step_id="evidence_fusion",
                operation="triage_evidence_fusion",
                handler_key="evidence_fusion",
                depends_on=fusion_deps,
                required_capability=Capability.FILE_READ.value,
                access_mode="READ",
                metadata={"component": "analysis_orchestrator", "target": can_path},
            )
        )
        return TaskGraph(
            goal=f"Unified read-only binary triage for {os.path.basename(can_path)}",
            steps=tuple(steps),
        )

    @staticmethod
    def _hash_optional_companion(path: Optional[str]) -> Optional[str]:
        if not path:
            return None
        try:
            can = PathIdentity.canonicalize(path)
            if not os.path.isfile(can):
                return None
            h = hashlib.sha256()
            with open(can, "rb") as fh:
                while chunk := fh.read(65536):
                    h.update(chunk)
            return h.hexdigest().lower()
        except Exception:
            return None

    @classmethod
    def triage_binary(
        cls,
        file_path: str,
        dmp_path: Optional[str] = None,
        ghidra_export_path: Optional[str] = None,
        function_name: Optional[str] = None,
        include_deobfuscation: bool = True,
        include_sensory: bool = True,
        include_hybrid_scan: bool = True,
        max_exports: int = 32,
        forensics_limit: int = 200,
        idempotency_key: Optional[str] = None,
        dry_run: bool = False,
        max_workers: Optional[int] = None,
        execution_store: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """
        Executes an end-to-end, read-only multi-engine triage of a binary file
        using a policy-governed DAG orchestrator with parallel read-only stages,
        optional idempotent replay/checkpointing, and unified EvidenceGraph fusion.
        """
        ExecutionGuard.request_access(
            component="analysis_orchestrator",
            operation="triage_binary",
            target=file_path,
            capability=Capability.FILE_READ,
            access_mode="READ",
        )
        can_path = PathIdentity.canonicalize(file_path)
        if not os.path.isfile(can_path):
            raise FileNotFoundError(f"Target binary not found: {file_path}")

        # Compute target binary hash and metadata for provenance verification
        sha256_hasher = hashlib.sha256()
        with open(can_path, "rb") as bf:
            while chunk := bf.read(65536):
                sha256_hasher.update(chunk)
        target_sha256 = sha256_hasher.hexdigest().lower()
        target_filename = os.path.basename(can_path)

        graph = cls._build_triage_graph(
            can_path=can_path,
            dmp_path=dmp_path,
            ghidra_export_path=ghidra_export_path,
            include_deobfuscation=include_deobfuscation,
            include_sensory=include_sensory,
            include_hybrid_scan=include_hybrid_scan,
        )
        target_resolver: Dict[str, str] = {st.step_id: str(st.metadata.get("target") or can_path) for st in graph.steps}

        _inspect_cache: Dict[str, Any] = {}

        def _inspect_once() -> Dict[str, Any]:
            # One shared inspection per triage: format checks in later
            # stages reuse it instead of re-parsing the target.
            if "res" not in _inspect_cache:
                from binary_inspector import BinaryFormatInspector
                _inspect_cache["res"] = BinaryFormatInspector.inspect(can_path)
            return _inspect_cache["res"]

        def _stage_binary_inspection(_step: TaskStep, _deps: Dict[str, Any]) -> Dict[str, Any]:
            try:
                pe_inspect_res = _inspect_once()
                if isinstance(pe_inspect_res, dict) and max_exports > 0:
                    exports = pe_inspect_res.get("exports")
                    if isinstance(exports, dict):
                        funcs = exports.get("functions")
                        if isinstance(funcs, list) and len(funcs) > max_exports:
                            exports_copy = dict(exports)
                            exports_copy["functions"] = funcs[:max_exports]
                            exports_copy["functions_truncated"] = True
                            exports_copy["truncated_from"] = len(funcs)
                            pe_inspect_res = dict(pe_inspect_res)
                            pe_inspect_res["exports"] = exports_copy
                            pe_inspect_res["exports_truncated"] = True
                    elif isinstance(exports, list) and len(exports) > max_exports:
                        pe_inspect_res = dict(pe_inspect_res)
                        pe_inspect_res["exports"] = exports[:max_exports]
                        pe_inspect_res["exports_truncated"] = True
                st_inspect = pe_inspect_res.get("status", "ok") if isinstance(pe_inspect_res, dict) else "ok"
                stage = {"status": st_inspect}
                if isinstance(pe_inspect_res, dict) and pe_inspect_res.get("error"):
                    # A declared parse error (e.g. ELF magic with no header)
                    # is not a clean inspection; triage must not read ok.
                    stage = {"status": "error", "error": pe_inspect_res["error"],
                             "format": pe_inspect_res.get("format")}
                if isinstance(pe_inspect_res, dict) and st_inspect == "ok":
                    # Truncated/malformed headers parse "successfully" with
                    # warnings; that is a partial inspection, not a clean ok
                    # (cycle 2: 100-byte ELF triaged ok with 0/31 sections).
                    warnings = pe_inspect_res.get("parse_warnings") or []
                    if warnings or pe_inspect_res.get("sections_truncated") or pe_inspect_res.get("segments_truncated"):
                        stage = {"status": "partial", "parse_warnings": list(warnings)}
                return {"stage": stage, "artifact": pe_inspect_res}
            except SecurityViolationError:
                raise
            except Exception as exc:
                return {"stage": {"status": "error", "error": str(exc)}, "artifact": None}

        def _stage_pe_deep_forensics(_step: TaskStep, _deps: Dict[str, Any]) -> Dict[str, Any]:
            try:
                with open(can_path, "rb") as _fh:
                    _magic = _fh.read(4)
                if _magic == b"\x7fELF":
                    # ELF target: deep ELF inspection is the honest
                    # equivalent stage, not a PE parse failure.
                    from binary_inspector import BinaryFormatInspector
                    elf_res = BinaryFormatInspector._parse_elf(can_path)
                    st = "error" if elf_res.get("error") else "ok"
                    return {"stage": {"status": st, "format": elf_res.get("format", "ELF")},
                            "artifact": elf_res}
                if _magic[:2] != b"MZ" and not can_path.lower().endswith((".py", ".pyw", ".pyi")):
                    # Neither PE, ELF, nor Python source (e.g. the bash
                    # /usr/bin/git wrapper, format SCRIPT). PE deep
                    # forensics does not apply; failing the stage with
                    # "missing MZ header" made triage partial_success for
                    # a correctly identified script. Declare the skip.
                    fmt = _inspect_once().get("format", "RAW_BINARY")
                    return {
                        "stage": {"status": "skipped",
                                  "reason": f"not_pe_elf_or_python:{fmt}",
                                  "format": fmt},
                        "artifact": None,
                    }
                from pe_deep_forensics import PeDeepForensicsInspector
                pe_forensics_res = PeDeepForensicsInspector().inspect(can_path, limit=forensics_limit)
                st_forensics = pe_forensics_res.get("status", "ok") if isinstance(pe_forensics_res, dict) else "ok"
                return {"stage": {"status": st_forensics}, "artifact": pe_forensics_res}
            except SecurityViolationError:
                raise
            except Exception as exc:
                return {"stage": {"status": "error", "error": str(exc)}, "artifact": None}

        def _stage_signature_intelligence(_step: TaskStep, _deps: Dict[str, Any]) -> Dict[str, Any]:
            try:
                from windows_intelligence.signature_intelligence import WindowsSignatureIntelligence
                # verify_file itself declares NOT_APPLICABLE_NON_PE for
                # Python source / shebang scripts (with interpreter) and
                # NOT_APPLICABLE_ELF for ELF; triage no longer patches the
                # verdict after the fact, so direct sig-verify and triage
                # cannot disagree on the same file.
                sig_res = WindowsSignatureIntelligence.verify_file(can_path, check_catalog=True)
                trust_stat = sig_res.get("trust_status", "UNKNOWN")
                st_sig = "ok"
                if trust_stat == "VERIFICATION_ERROR":
                    st_sig = "verification_error"
                elif trust_stat == "REVOKED":
                    st_sig = "untrusted_revoked"
                elif trust_stat in ("EXPIRED", "UNTRUSTED_ROOT"):
                    st_sig = "untrusted"
                return {
                    "stage": {
                        "status": st_sig,
                        "trust_status": trust_stat,
                        "is_verified": bool(sig_res.get("is_verified", False)),
                    },
                    "artifact": sig_res,
                }
            except SecurityViolationError:
                raise
            except Exception as exc:
                return {"stage": {"status": "error", "error": str(exc)}, "artifact": None}

        def _stage_deobfuscation(_step: TaskStep, _deps: Dict[str, Any]) -> Dict[str, Any]:
            try:
                from binary_neural_engine import ContinuousDeobfuscator
                deobf_res = ContinuousDeobfuscator.analyze_file(
                    can_path, length=4096, inspection=(_deps.get("binary_inspection") or {}).get("artifact")
                )
                st_deobf = deobf_res.get("status", "ok") if isinstance(deobf_res, dict) else "ok"
                stage = {"status": st_deobf}
                if st_deobf == "skipped" and isinstance(deobf_res, dict) and deobf_res.get("reason"):
                    stage["reason"] = deobf_res["reason"]
                return {"stage": stage, "artifact": deobf_res}
            except SecurityViolationError:
                raise
            except Exception as exc:
                return {"stage": {"status": "error", "error": str(exc)}, "artifact": None}

        def _stage_sensory_perception(_step: TaskStep, _deps: Dict[str, Any]) -> Dict[str, Any]:
            try:
                from binary_neural_engine import SensoryCortex
                if os.path.getsize(can_path) == 0:
                    return {"stage": {"status": "skipped", "reason": "empty_input"}, "artifact": None}
                hybrid = (_deps.get("embedded_ai_scan") or {}).get("artifact")
                sensory_res = SensoryCortex().evaluate_all_senses(
                    file_path=can_path,
                    inspection=(_deps.get("binary_inspection") or {}).get("artifact"),
                    include_deobfuscation=include_deobfuscation,
                    include_hybrid_scan=include_hybrid_scan and hybrid is not None,
                    hybrid_report=hybrid,
                )
                return {
                    "stage": {
                        "status": "ok" if isinstance(sensory_res, dict) and sensory_res.get("senses") else "partial",
                        "active_senses_count": sensory_res.get("active_senses_count", 0) if isinstance(sensory_res, dict) else 0,
                        "score_semantics": "Static capability indicator, not measured accuracy",
                        "overall_sensory_efficiency": sensory_res.get("overall_sensory_efficiency") if isinstance(sensory_res, dict) else None,
                    },
                    "artifact": sensory_res,
                }
            except SecurityViolationError:
                raise
            except Exception as exc:
                return {"stage": {"status": "error", "error": str(exc)}, "artifact": None}

        def _stage_embedded_ai_scan(_step: TaskStep, _deps: Dict[str, Any]) -> Dict[str, Any]:
            try:
                from binary_neural_engine import HybridBinaryDissector
                # Engine scan deep-validates GGUF findings (shared with
                # CLI scan-hybrid / MCP scan_hybrid): defective
                # containers arrive downgraded to LOW with defect codes.
                hybrid_res = HybridBinaryDissector.scan_for_embedded_logic(can_path)
                st_hybrid = "ok" if isinstance(hybrid_res, dict) else "error"
                stage = {
                    "status": st_hybrid,
                    "is_hybrid_binary": bool(hybrid_res.get("is_hybrid_binary", False)) if isinstance(hybrid_res, dict) else False,
                    "embedded_logic_assets_count": hybrid_res.get("embedded_logic_assets_count", 0) if isinstance(hybrid_res, dict) else 0,
                }
                if isinstance(hybrid_res, dict):
                    gguf = [f for f in hybrid_res.get("findings", []) or []
                            if isinstance(f, dict)
                            and str(f.get("identifier", "")).startswith("GGUF")]
                    if gguf:
                        codes: List[str] = []
                        for f in gguf:
                            for d in (f.get("gguf_deep_validation") or {}).get("defects", []) or []:
                                if d.get("code") and d["code"] not in codes:
                                    codes.append(d["code"])
                        stage["gguf_findings_count"] = len(gguf)
                        stage["gguf_defective_count"] = sum(
                            1 for f in gguf
                            if (f.get("gguf_deep_validation") or {}).get("defects"))
                        stage["gguf_defect_codes"] = codes
                return {"stage": stage, "artifact": hybrid_res}
            except SecurityViolationError:
                raise
            except Exception as exc:
                return {"stage": {"status": "error", "error": str(exc)}, "artifact": None}

        def _stage_slack_and_overlay(_step: TaskStep, _deps: Dict[str, Any]) -> Dict[str, Any]:
            try:
                from windows_intelligence.evidence_engine.binary_slack_inspector import BinarySlackInspector
                # Only reuse a successful PE result. Other formats need their own dispatcher.
                deep = (_deps.get("pe_deep_forensics") or {}).get("artifact") or {}
                slack_res = deep.get("slack_and_overlay")
                if not isinstance(slack_res, dict) or slack_res.get("status") != "ok":
                    slack_res = BinarySlackInspector.inspect_file(can_path)
                st_slack = slack_res.get("status", "ok") if isinstance(slack_res, dict) else "ok"
                return {
                    "stage": {
                        "status": st_slack,
                        "has_trailing_slack": slack_res.get("has_trailing_slack", False),
                        "slack_bytes_count": slack_res.get("slack_bytes_count", 0),
                        "slack_type": slack_res.get("slack_type", "CLEAN_EXACT_EOF"),
                    },
                    "artifact": slack_res,
                }
            except SecurityViolationError:
                raise
            except Exception as exc:
                return {"stage": {"status": "error", "error": str(exc)}, "artifact": None}

        def _stage_crash_rca(_step: TaskStep, _deps: Dict[str, Any]) -> Dict[str, Any]:
            try:
                from windows_intelligence import CrashRootCauseAnalyzer
                crash_rca_res = CrashRootCauseAnalyzer.analyze_crash(
                    dump_target=dmp_path,
                    binary_path=can_path,
                )
                return {
                    "stage": {"status": crash_rca_res.get("status", "ok") if isinstance(crash_rca_res, dict) else "ok"},
                    "artifact": crash_rca_res,
                }
            except SecurityViolationError:
                raise
            except Exception as exc:
                return {"stage": {"status": "error", "error": str(exc)}, "artifact": None}

        def _stage_ghidra_analysis(_step: TaskStep, deps: Dict[str, Any]) -> Dict[str, Any]:
            crash_entry = deps.get("crash_rca") or {}
            crash_rca_res = crash_entry.get("artifact")
            ghidra_cg_res: Optional[Dict[str, Any]] = None
            ghidra_df_res: Optional[Dict[str, Any]] = None
            ghidra_provenance: Dict[str, Any] = {"status": "NOT_PROVIDED", "verified": False}
            try:
                from ghidra_export_store import GhidraExportStore
                from ghidra_pcode_vectorizer import GhidraDeepAnalyzer
                with GhidraExportStore.from_path(ghidra_export_path) as store:
                    ghidra_provenance, is_cryptographically_proven, is_heuristic_match = (
                        cls.verify_ghidra_export_provenance(
                            store, target_sha256=target_sha256, target_filename=target_filename
                        )
                    )

                    if is_cryptographically_proven or is_heuristic_match:
                        analyzer = GhidraDeepAnalyzer()
                        ghidra_cg_res = analyzer.build_call_graph_and_xrefs(
                            store, target_function=function_name
                        )
                        fault_addrs: List[int] = []
                        culprit_reg: Optional[str] = None
                        if isinstance(crash_rca_res, dict) and crash_rca_res.get("status") == "success":
                            culprit_reg = crash_rca_res.get("culprit_register")
                            for key in ("fault_virtual_address", "fault_rva"):
                                raw_a = crash_rca_res.get(key)
                                if isinstance(raw_a, str) and raw_a.strip().lower().startswith("0x"):
                                    try:
                                        fault_addrs.append(int(raw_a, 16))
                                    except ValueError:
                                        pass
                                elif isinstance(raw_a, int):
                                    fault_addrs.append(raw_a)
                            raw_ib = store.get("image_base")
                            if isinstance(raw_ib, str) and raw_ib.strip().lower().startswith("0x"):
                                try:
                                    ib_val = int(raw_ib, 16)
                                    for a in list(fault_addrs):
                                        if a < ib_val:
                                            fault_addrs.append(ib_val + a)
                                except ValueError:
                                    pass
                        fn_match = None
                        if function_name:
                            fn_match = store.get_function(function_name)
                        elif fault_addrs:
                            fn_match = store.get_function_containing_address(fault_addrs)
                        if fn_match:
                            ghidra_df_res = analyzer.slice_data_flow(
                                fn_match,
                                target_address=fault_addrs or None,
                                target_register=culprit_reg,
                                image_base=store.get("image_base"),
                            )
                    else:
                        ghidra_cg_res = None
                        ghidra_df_res = None

                if not is_cryptographically_proven and not is_heuristic_match:
                    status_code = (
                        "provenance_tampered"
                        if ghidra_provenance.get("status") == "PROVENANCE_CONTENT_TAMPERED"
                        else "provenance_mismatch"
                    )
                    stage_info = {
                        "status": status_code,
                        "provenance": ghidra_provenance,
                        "error": ghidra_provenance.get("warning", "Ghidra export provenance verification failed."),
                    }
                elif is_heuristic_match:
                    stage_info = {
                        "status": "heuristic_unverified",
                        "provenance": ghidra_provenance,
                        "warning": ghidra_provenance.get("warning"),
                    }
                else:
                    cg_stat = ghidra_cg_res.get("status", "ok") if isinstance(ghidra_cg_res, dict) else "ok"
                    stage_info = {
                        "status": cg_stat,
                        "provenance": ghidra_provenance,
                    }
                return {
                    "stage": stage_info,
                    "call_graph": ghidra_cg_res,
                    "data_flow": ghidra_df_res,
                    "provenance": ghidra_provenance,
                }
            except SecurityViolationError:
                raise
            except Exception as exc:
                return {
                    "stage": {"status": "error", "error": str(exc)},
                    "call_graph": None,
                    "data_flow": None,
                    "provenance": ghidra_provenance,
                }

        def _stage_evidence_fusion(_step: TaskStep, deps: Dict[str, Any]) -> Dict[str, Any]:
            stages: Dict[str, Dict[str, Any]] = {}
            for sid in ("binary_inspection", "pe_deep_forensics", "signature_intelligence"):
                stages[sid] = (deps.get(sid) or {}).get("stage", {"status": "error"})

            if include_deobfuscation:
                stages["deobfuscation"] = (deps.get("deobfuscation") or {}).get("stage", {"status": "error"})
            else:
                stages["deobfuscation"] = {"status": "skipped", "reason": "disabled_by_caller"}

            if include_sensory:
                stages["sensory_perception"] = (deps.get("sensory_perception") or {}).get("stage", {"status": "error"})
            else:
                stages["sensory_perception"] = {"status": "skipped", "reason": "disabled_by_caller"}

            if include_hybrid_scan:
                stages["embedded_ai_scan"] = (deps.get("embedded_ai_scan") or {}).get("stage", {"status": "error"})
            else:
                stages["embedded_ai_scan"] = {"status": "skipped", "reason": "disabled_by_caller"}

            stages["slack_and_overlay"] = (deps.get("slack_and_overlay") or {}).get("stage", {"status": "error"})

            if dmp_path:
                stages["crash_rca"] = (deps.get("crash_rca") or {}).get("stage", {"status": "error"})
            else:
                stages["crash_rca"] = {"status": "skipped", "reason": "no_dmp_path_provided"}

            if ghidra_export_path:
                gh_out = deps.get("ghidra_analysis") or {}
                stages["ghidra_analysis"] = gh_out.get("stage", {"status": "error"})
                ghidra_cg_res = gh_out.get("call_graph")
                ghidra_df_res = gh_out.get("data_flow")
                ghidra_provenance = gh_out.get("provenance") or {"status": "NOT_PROVIDED", "verified": False}
            else:
                stages["ghidra_analysis"] = {"status": "skipped", "reason": "no_ghidra_export_provided"}
                ghidra_cg_res = None
                ghidra_df_res = None
                ghidra_provenance = {"status": "NOT_PROVIDED", "verified": False}

            pe_inspect_res = (deps.get("binary_inspection") or {}).get("artifact")
            pe_forensics_res = (deps.get("pe_deep_forensics") or {}).get("artifact")
            sig_res = (deps.get("signature_intelligence") or {}).get("artifact")
            deobf_res = (deps.get("deobfuscation") or {}).get("artifact")
            sensory_res = (deps.get("sensory_perception") or {}).get("artifact")
            hybrid_res = (deps.get("embedded_ai_scan") or {}).get("artifact")
            slack_res = (deps.get("slack_and_overlay") or {}).get("artifact")
            crash_rca_res = (deps.get("crash_rca") or {}).get("artifact")

            from windows_intelligence.evidence_engine.graph_model import fuse_static_dynamic_ghidra
            fused = fuse_static_dynamic_ghidra(
                pe_forensics=pe_forensics_res,
                crash_rca=crash_rca_res,
                ghidra_call_graph=ghidra_cg_res,
                ghidra_data_flow=ghidra_df_res,
                binary_inspection=pe_inspect_res,
                signature_intel=sig_res,
                deobfuscation=deobf_res,
                ghidra_provenance=ghidra_provenance,
                sensory_audit=sensory_res,
                embedded_ai_scan=hybrid_res,
                slack_forensics=slack_res,
            )

            synthesis = cls._synthesize_triage_summary(
                can_path=can_path,
                pe_inspect=pe_inspect_res,
                pe_forensics=pe_forensics_res,
                sig_intel=sig_res,
                deobf=deobf_res,
                crash_rca=crash_rca_res,
                ghidra_cg=ghidra_cg_res,
                ghidra_prov=ghidra_provenance,
                slack_res=slack_res,
                sensory_res=sensory_res,
                hybrid_res=hybrid_res,
            )

            failed_stages = [
                name for name, st in stages.items()
                if st.get("status") in ("error", "failed", "provenance_mismatch", "provenance_tampered")
            ]
            partial_stages = [
                name for name, st in stages.items()
                # "anomaly"/"warning" are stage verdicts for truncated or
                # malformed targets (e.g. slack TRUNCATED_PE_SECTION); the
                # overall status must not report "ok" over them (cycle 2:
                # half-truncated PE triaged as ok).
                if st.get("status") in ("partial", "partial_success", "verification_error", "untrusted", "untrusted_revoked", "heuristic_unverified", "anomaly", "warning")
            ]
            active_stages = [name for name, st in stages.items() if st.get("status") != "skipped"]

            if failed_stages and len(failed_stages) == len(active_stages):
                overall_status = "error"
            elif failed_stages or partial_stages:
                overall_status = "partial_success"
            else:
                overall_status = "ok"

            return {
                "status": overall_status,
                "epistemic_classification": "UNIFIED_BINARY_TRIAGE",
                "target_file": can_path,
                "file_name": os.path.basename(can_path),
                "target_sha256": target_sha256,
                "stage_statuses": stages,
                "failed_stages": failed_stages,
                "partial_stages": partial_stages,
                "summary": synthesis,
                "evidence_graph": fused.get("fused_graph", {}),
                "artifacts": {
                    "binary_inspection": pe_inspect_res,
                    "pe_deep_forensics": pe_forensics_res,
                    "signature_intelligence": sig_res,
                    "deobfuscation": deobf_res,
                    "sensory_perception": sensory_res,
                    "embedded_ai_scan": hybrid_res,
                    "slack_and_overlay": slack_res,
                    "crash_rca": crash_rca_res,
                    "ghidra_call_graph": ghidra_cg_res,
                    "ghidra_data_flow": ghidra_df_res,
                },
            }

        handlers = {
            "binary_inspection": _stage_binary_inspection,
            "pe_deep_forensics": _stage_pe_deep_forensics,
            "signature_intelligence": _stage_signature_intelligence,
            "deobfuscation": _stage_deobfuscation,
            "sensory_perception": _stage_sensory_perception,
            "embedded_ai_scan": _stage_embedded_ai_scan,
            "slack_and_overlay": _stage_slack_and_overlay,
            "crash_rca": _stage_crash_rca,
            "ghidra_analysis": _stage_ghidra_analysis,
            "evidence_fusion": _stage_evidence_fusion,
        }
        req_params = {
            "report_revision": 2,
            "file_path": can_path,
            "dmp_path": dmp_path,
            "dmp_sha256": cls._hash_optional_companion(dmp_path),
            "ghidra_export_path": ghidra_export_path,
            "ghidra_sha256": cls._hash_optional_companion(ghidra_export_path),
            "function_name": function_name,
            "include_deobfuscation": bool(include_deobfuscation),
            "include_sensory": bool(include_sensory),
            "include_hybrid_scan": bool(include_hybrid_scan),
            "max_exports": int(max_exports),
            "forensics_limit": int(forensics_limit),
        }

        orch_res = TaskOrchestrator.execute_graph(
            operation="triage_binary",
            graph=graph,
            handlers=handlers,
            request_params=req_params,
            target_sha256=target_sha256,
            target_resolver=target_resolver,
            store=execution_store,
            idempotency_key=idempotency_key,
            dry_run=dry_run,
            confirmation_granted=True,
            max_workers=max_workers,
            fail_fast=False,
        )

        if orch_res.get("dry_run"):
            return {
                "status": "validated",
                "dry_run": True,
                "epistemic_classification": "UNIFIED_BINARY_TRIAGE",
                "target_file": can_path,
                "file_name": os.path.basename(can_path),
                "target_sha256": target_sha256,
                "execution_plan": orch_res["execution_plan"],
            }

        triage_payload = dict(orch_res["step_results"]["evidence_fusion"])
        receipt = orch_res.get("receipt") or {}
        triage_payload["execution_receipt"] = receipt
        triage_payload["orchestration"] = {
            "execution_id": orch_res.get("execution_id"),
            "attempt_id": orch_res.get("attempt_id"),
            "fencing_token": orch_res.get("fencing_token"),
            "idempotent_replay": bool(orch_res.get("idempotent_replay", False)),
            "plan_hash": (orch_res.get("execution_plan") or {}).get("plan_hash"),
            "policy_fingerprint": compute_policy_fingerprint(ExecutionGuard.get_current_scope()),
            "worker_budget": orch_res.get("worker_budget"),
        }
        return triage_payload

    @staticmethod
    def compute_ghidra_export_content_sha256(store_or_payload: Any) -> str:
        """Computes a canonical SHA-256 digest of exported Ghidra program metadata and functions."""
        if isinstance(store_or_payload, dict):
            prog_name = str(store_or_payload.get("program_name") or "")
            img_base = str(store_or_payload.get("image_base") or "")
            target_sha = str(store_or_payload.get("sha256") or "").lower()
            funcs = store_or_payload.get("functions") or []
        else:
            prog_name = str(store_or_payload.get("program_name") or "")
            img_base = str(store_or_payload.get("image_base") or "")
            target_sha = str(store_or_payload.get("sha256") or "").lower()
            funcs = list(store_or_payload.iter_functions()) if hasattr(store_or_payload, "iter_functions") else (store_or_payload.get("functions") or [])
        canonical = json.dumps(
            {
                "program_name": prog_name,
                "image_base": img_base,
                "sha256": target_sha,
                "functions": funcs,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def verify_ghidra_export_provenance(
        cls,
        store: Any,
        target_sha256: str,
        target_filename: str,
    ) -> tuple:
        """Verifies that a Ghidra export truly belongs to the analyzed target binary.

        Single authoritative implementation shared by the triage orchestrator and
        the MCP ``bintra_fuse_evidence`` tool so that provenance quarantine rules
        cannot drift between entry points.

        Validates optional independent export-content manifests (``<export>.provenance.json``
        or ``provenance_manifest`` / ``export_content_sha256`` with optional HMAC signature)
        so post-export tampering with function/P-Code records is detected and quarantined.

        Returns ``(provenance_dict, is_cryptographically_proven, is_heuristic_match)``.
        """
        gh_prog_name = str(store.get("program_name") or "")
        gh_sha256 = str(store.get("sha256") or "").lower()

        is_cryptographically_proven = False
        is_heuristic_match = False

        # Inspect independent sidecar or embedded content manifest if present
        manifest: Optional[Dict[str, Any]] = None
        manifest_source: Optional[str] = None
        embedded_manifest = store.get("provenance_manifest")
        if isinstance(embedded_manifest, dict):
            manifest = embedded_manifest
            manifest_source = "embedded_manifest"
        declared_content_sha = str(store.get("export_content_sha256") or "").lower()

        source_path = getattr(store, "source_path", None)
        if isinstance(source_path, str) and source_path:
            sidecar_path = f"{source_path}.provenance.json"
            if os.path.isfile(sidecar_path):
                try:
                    with open(sidecar_path, "r", encoding="utf-8") as mf:
                        loaded = json.load(mf)
                    if isinstance(loaded, dict):
                        manifest = loaded
                        manifest_source = sidecar_path
                except Exception as exc:
                    return (
                        {
                            "status": "PROVENANCE_CONTENT_TAMPERED",
                            "verified": False,
                            "content_integrity": "CORRUPT_SIDECAR_MANIFEST",
                            "warning": f"Ghidra provenance sidecar '{sidecar_path}' could not be parsed ({exc}). Quarantined.",
                        },
                        False,
                        False,
                    )

        expected_content_sha = str((manifest or {}).get("export_content_sha256") or declared_content_sha or "").lower()
        manifest_target_sha = str((manifest or {}).get("target_sha256") or "").lower()
        if manifest_target_sha and manifest_target_sha != target_sha256:
            return (
                {
                    "status": "PROVENANCE_HASH_MISMATCH",
                    "verified": False,
                    "export_sha256": manifest_target_sha,
                    "target_sha256": target_sha256,
                    "warning": f"Ghidra provenance manifest target SHA-256 ({manifest_target_sha}) does not match target ({target_sha256}). Quarantined.",
                },
                False,
                False,
            )

        independent_verified = False
        hmac_verified = False
        hmac_status = "UNSIGNED_MANIFEST"
        if expected_content_sha:
            actual_content_sha = cls.compute_ghidra_export_content_sha256(store)
            if actual_content_sha != expected_content_sha:
                return (
                    {
                        "status": "PROVENANCE_CONTENT_TAMPERED",
                        "verified": False,
                        "hmac_verified": False,
                        "hmac_status": "NOT_CHECKED_HASH_MISMATCH",
                        "content_integrity": "CONTENT_SHA256_MISMATCH",
                        "expected_content_sha256": expected_content_sha,
                        "actual_content_sha256": actual_content_sha,
                        "manifest_source": manifest_source,
                        "warning": "Ghidra export content digest mismatches declared/sidecar manifest (post-export tampering suspected). Quarantined.",
                    },
                    False,
                    False,
                )
            hmac_sig = str((manifest or {}).get("hmac_sha256") or "").lower()
            raw_hmac_key = os.environ.get("BINTRA_PROVENANCE_HMAC_KEY") or ""
            hmac_key = raw_hmac_key if raw_hmac_key.strip() else ""
            if hmac_key:
                if not hmac_sig:
                    return (
                        {
                            "status": "PROVENANCE_CONTENT_TAMPERED",
                            "verified": False,
                            "hmac_verified": False,
                            "hmac_status": "HMAC_SIGNATURE_MISSING",
                            "content_integrity": "HMAC_SIGNATURE_MISSING",
                            "manifest_source": manifest_source,
                            "warning": "BINTRA_PROVENANCE_HMAC_KEY is configured, but provenance manifest lacks 'hmac_sha256'. Quarantined.",
                        },
                        False,
                        False,
                    )
                msg = f"{manifest_target_sha or gh_sha256}:{actual_content_sha}".encode("utf-8")
                expected_hmac = hmac.new(hmac_key.encode("utf-8"), msg, hashlib.sha256).hexdigest().lower()
                if not hmac.compare_digest(hmac_sig, expected_hmac):
                    return (
                        {
                            "status": "PROVENANCE_CONTENT_TAMPERED",
                            "verified": False,
                            "hmac_verified": False,
                            "hmac_status": "HMAC_SIGNATURE_MISMATCH",
                            "content_integrity": "HMAC_SIGNATURE_MISMATCH",
                            "warning": "Ghidra provenance HMAC signature verification failed. Quarantined.",
                        },
                        False,
                        False,
                    )
                hmac_verified = True
                hmac_status = "VERIFIED"
            else:
                hmac_status = "HMAC_PRESENT_UNVERIFIED_NO_KEY" if hmac_sig else "UNSIGNED_NO_TRUST_KEY"
            independent_verified = True

        if gh_sha256:
            if gh_sha256 == target_sha256:
                provenance = {
                    "status": "VERIFIED_CRYPTOGRAPHIC_HASH",
                    "verified": True,
                    "matched_sha256": gh_sha256,
                    "program_name": gh_prog_name,
                    "independent_integrity_verified": independent_verified,
                    "hmac_verified": hmac_verified,
                    "hmac_status": hmac_status,
                    "content_integrity": (
                        "VERIFIED_INDEPENDENT_MANIFEST_HMAC"
                        if hmac_verified
                        else ("VERIFIED_INDEPENDENT_MANIFEST" if independent_verified else "SELF_ASSERTED_TARGET_HASH_ONLY")
                    ),
                }
                if manifest_source:
                    provenance["manifest_source"] = manifest_source
                if not independent_verified:
                    provenance["caveat"] = (
                        "Target SHA-256 matches, but export lacks an independent .provenance.json content digest; "
                        "post-export edits to function records cannot be independently ruled out."
                    )
                elif not hmac_verified:
                    provenance["caveat"] = (
                        "Content SHA-256 matches sidecar/embedded manifest, but external trust key "
                        "(BINTRA_PROVENANCE_HMAC_KEY) is not configured/verified; export authenticity is unanchored."
                    )
                is_cryptographically_proven = True
            else:
                provenance = {
                    "status": "PROVENANCE_HASH_MISMATCH",
                    "verified": False,
                    "export_sha256": gh_sha256,
                    "target_sha256": target_sha256,
                    "warning": f"Ghidra export SHA-256 ({gh_sha256}) does not match target ({target_sha256}). Quarantined."
                }
        elif gh_prog_name:
            target_stem = Path(target_filename).stem.lower()
            gh_stem = Path(gh_prog_name).stem.lower()
            if target_stem in gh_stem or gh_stem in target_stem:
                provenance = {
                    "status": "HEURISTIC_NAME_MATCH",
                    "verified": False,
                    "is_heuristic": True,
                    "program_name": gh_prog_name,
                    "independent_integrity_verified": independent_verified,
                    "warning": f"Matched by filename heuristic '{gh_prog_name}' only; cryptographic hash unavailable."
                }
                is_heuristic_match = True
            else:
                provenance = {
                    "status": "PROVENANCE_NAME_MISMATCH",
                    "verified": False,
                    "export_program_name": gh_prog_name,
                    "target_filename": target_filename,
                    "warning": f"Ghidra export program '{gh_prog_name}' does not match target filename '{target_filename}'. Quarantined."
                }
        else:
            provenance = {
                "status": "UNVERIFIED_NO_METADATA",
                "verified": False,
                "warning": "Ghidra export lacks program_name or sha256 metadata. Quarantined."
            }
        return provenance, is_cryptographically_proven, is_heuristic_match

    @staticmethod
    def _synthesize_triage_summary(
        can_path: str,
        pe_inspect: Optional[Dict[str, Any]],
        pe_forensics: Optional[Dict[str, Any]],
        sig_intel: Optional[Dict[str, Any]],
        deobf: Optional[Dict[str, Any]],
        crash_rca: Optional[Dict[str, Any]],
        ghidra_cg: Optional[Dict[str, Any]],
        ghidra_prov: Optional[Dict[str, Any]] = None,
        slack_res: Optional[Dict[str, Any]] = None,
        sensory_res: Optional[Dict[str, Any]] = None,
        hybrid_res: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Separates observed facts from heuristic indicators and proposes next steps."""
        observed_facts: List[str] = []
        heuristic_indicators: List[str] = []
        recommended_next_tools: List[str] = []

        if pe_inspect and isinstance(pe_inspect, dict):
            fmt = pe_inspect.get("format") or pe_inspect.get("architecture")
            if fmt:
                observed_facts.append(f"Binary format/architecture: {fmt}")
            mit = pe_inspect.get("mitigations") or pe_inspect.get("security_mitigations") or {}
            if isinstance(mit, dict) and mit:
                disabled = [k for k, v in mit.items() if v is False]
                if disabled:
                    observed_facts.append(f"Disabled PE mitigations: {', '.join(sorted(disabled))}")
            # The embedded scan is a fallback, not a peer measurement.
            values = [pe_inspect.get(k) for k in (
                "overall_entropy", "overall_shannon_entropy", "shannon_entropy"
            )]
            values = [v for v in values if type(v) in (int, float) and 0 <= v <= 8]
            conflict = len(set(values)) > 1
            entropy = None
            if conflict:
                heuristic_indicators.append("ENTROPY_SOURCE_CONFLICT")
            elif values:
                entropy = values[0]
            elif isinstance(pe_inspect.get("embedded_ai_scan"), dict):
                fallback = pe_inspect["embedded_ai_scan"].get("overall_shannon_entropy")
                if type(fallback) in (int, float) and 0 <= fallback <= 8:
                    entropy = fallback
            if entropy is None and not conflict:
                # Whole-file entropy already measured by the hybrid scan in
                # this same triage; prefer it over any section aggregate so
                # the summary cannot contradict the artifacts (cycle 2:
                # ELF summary said 2.60 while whole-file entropy was 1.7832).
                # It never overrides a declared source conflict above.
                hybrid_entropy = (hybrid_res or {}).get("overall_shannon_entropy")
                if type(hybrid_entropy) in (int, float) and 0 <= hybrid_entropy <= 8:
                    entropy = hybrid_entropy
            if entropy is None and not conflict:
                # Size-weighted section aggregate. ELF sections carry "size",
                # PE sections "raw_size"; zero-size sections (NULL/.bss) must
                # not drag the mean as equal-weight 0.0 entries.
                secs = []
                for s in (pe_inspect.get("sections") or []):
                    if not isinstance(s, dict) or type(s.get("shannon_entropy")) not in (int, float):
                        continue
                    size = s.get("raw_size", s.get("size", 0))
                    if isinstance(size, (int, float)) and size > 0:
                        secs.append((float(s["shannon_entropy"]), int(size)))
                if secs:
                    total_raw = sum(size for _, size in secs)
                    entropy = round(sum(ent * size for ent, size in secs) / total_raw, 4)
            if isinstance(entropy, (int, float)):
# The hybrid scan measures only the first 512 KiB; declare the
                # sample instead of presenting it as whole-file fact.
                if (hybrid_res or {}).get("entropy_sample_truncated"):
                    sample_bytes = (hybrid_res or {}).get("entropy_sample_bytes")
                    observed_facts.append(
                        f"Shannon entropy of first {sample_bytes} bytes (sample, "
                        f"not whole file): {entropy:.2f}")
                else:
                    observed_facts.append(f"Observed Shannon entropy: {entropy:.2f}")
                if entropy > 7.2:
                    heuristic_indicators.append("HIGH_BYTE_ENTROPY")
                    recommended_next_tools.append("bintra_deobfuscate_binary")

        if slack_res and isinstance(slack_res, dict):
            if slack_res.get("has_trailing_slack"):
                stype = slack_res.get("slack_type", "UNMAPPED_SLACK")
                scnt = slack_res.get("slack_bytes_count", 0)
                if slack_res.get("unknown_overlay_bytes") == 0 and "REGION" in stype:
                    observed_facts.append(
                        f"Known post-section region: {scnt} bytes ({stype}); no unmapped overlay"
                    )
                else:
                    observed_facts.append(f"Binary slack space detected: {scnt} bytes ({stype})")
                if "SUSPICIOUS" in stype:
                    heuristic_indicators.append(f"SUSPICIOUS_TRAILING_OVERLAY:{stype}")

        if sensory_res and isinstance(sensory_res, dict) and sensory_res.get("senses"):
            active_cnt = sensory_res.get("active_senses_count", 0)
            observed_facts.append(f"Sensory Cortex reported {active_cnt}/10 capability groups (static, not accuracy)")
            for s_key, s_val in sensory_res.get("senses", {}).items():
                if not isinstance(s_val, dict):
                    continue
                anomalies = s_val.get("telemetry", {}).get("anomalies") if isinstance(s_val.get("telemetry"), dict) else None
                if anomalies:
                    heuristic_indicators.append(f"SENSE_ANOMALY:{s_key}:{anomalies}")

        if hybrid_res and isinstance(hybrid_res, dict):
            findings = [f for f in (hybrid_res.get("findings") or []) if isinstance(f, dict)]
            # LOW findings are unverified magic-byte candidates (chrome:
            # one TFL3 candidate, is_hybrid_binary=False). Counting them
            # as "assets detected" + EMBEDDED_NEURAL_INFERENCE_LOGIC_PRESENT
            # overclaimed what the scan itself declared unverified.
            confirmed = [f for f in findings if f.get("confidence") != "LOW"]
            candidates = [f for f in findings if f.get("confidence") == "LOW"]
            if hybrid_res.get("is_hybrid_binary") or confirmed:
                frameworks = sorted({
                    str(f.get("kind") or f.get("type") or "ASSET") for f in confirmed
                })
                observed_facts.append(
                    f"Embedded neural inference assets detected: {len(confirmed)}"
                    + (f" (kinds: {', '.join(frameworks)})" if frameworks else "")
                )
                heuristic_indicators.append("EMBEDDED_NEURAL_INFERENCE_LOGIC_PRESENT")
                recommended_next_tools.append("bintra_wsp_audit")
                recommended_next_tools.append("bintra_dump_bytes")
            if candidates:
                kinds = sorted({str(f.get("type") or "ASSET") for f in candidates})
                observed_facts.append(
                    f"Unverified embedded-asset candidates (LOW confidence, "
                    f"not counted as detections): {len(candidates)} ({', '.join(kinds)})"
                )
            # GGUF deep-validation verdict declared in the summary too
            # (survives --summary-only, which condenses artifacts):
            # defective containers carry their codes; valid containers
            # with unverified IQ/TQ types keep their warnings declared.
            gguf = [f for f in findings
                    if str(f.get("identifier", "")).startswith("GGUF")]
            defective = [f for f in gguf
                         if (f.get("gguf_deep_validation") or {}).get("defects")]
            if defective:
                codes = []
                for f in defective:
                    for d in f["gguf_deep_validation"]["defects"]:
                        if d.get("code") and d["code"] not in codes:
                            codes.append(d["code"])
                observed_facts.append(
                    f"GGUF deep validation failed for {len(defective)} "
                    f"finding(s); defect codes: {', '.join(codes)} "
                    f"(downgraded to LOW, not counted as verified "
                    f"embedded assets)"
                )
                heuristic_indicators.append("GGUF_DEEP_VALIDATION_FAILED")
            warned = [f for f in gguf if f not in defective
                      and (f.get("gguf_deep_validation") or {}).get("warnings")]
            if warned:
                warnings = []
                for f in warned:
                    for w in f["gguf_deep_validation"]["warnings"]:
                        if w not in warnings:
                            warnings.append(w)
                observed_facts.append(
                    "GGUF deep validation passed with declared warnings "
                    "(unverified tensor types; bounds/overlap not "
                    f"checked for them): {'; '.join(warnings)}"
                )

        if pe_forensics and pe_forensics.get("status") == "ok":
            pdata = pe_forensics.get("pdata_functions") or {}
            # Python-source fallback artifact has no total_runtime_functions;
            # defaulting to 0 fabricated "Recovered 0 .pdata..." for .py files.
            if "total_runtime_functions" in pdata:
                pdata_cnt = pdata.get("total_runtime_functions", 0)
                rtti_cnt = pe_forensics.get("msvc_rtti", {}).get("vftables_count", 0)
                observed_facts.append(f"Recovered {pdata_cnt} .pdata runtime functions and {rtti_cnt} MSVC RTTI vftables")

        if sig_intel and isinstance(sig_intel, dict):
            t_stat = sig_intel.get("trust_status", "UNKNOWN")
            is_ver = bool(sig_intel.get("is_verified", False))
            observed_facts.append(f"Signature trust_status={t_stat} (cryptographically_verified={is_ver})")
            for rf in sig_intel.get("risk_flags", []):
                heuristic_indicators.append(rf)
            if t_stat == "SIGNATURE_PRESENT_UNVERIFIED":
                recommended_next_tools.append("verify_on_windows_host_with_WinVerifyTrust")

        if deobf and isinstance(deobf, dict):
            cff = deobf.get("control_flow_flattening") or {}
            if cff.get("has_control_flow_flattening"):
                heuristic_indicators.append("CONTROL_FLOW_FLATTENING_DETECTED")
                recommended_next_tools.append("bintra_ghidra_headless")
            op_cnt = deobf.get("opaque_predicates_detected", 0)
            if isinstance(op_cnt, int) and op_cnt > 0 and deobf.get("predicate_scope") != "unverified_raw_pattern":
                heuristic_indicators.append(f"OPAQUE_PREDICATES_DETECTED:{op_cnt}")

        if crash_rca and isinstance(crash_rca, dict):
            exc = crash_rca.get("exception_code")
            if exc:
                observed_facts.append(f"Correlated crash exception: {exc}")

        if ghidra_prov and isinstance(ghidra_prov, dict):
            p_stat = ghidra_prov.get("status", "UNVERIFIED")
            if p_stat == "VERIFIED_CRYPTOGRAPHIC_HASH":
                observed_facts.append(f"Ghidra export provenance cryptographically verified: {p_stat}")
                if not ghidra_prov.get("independent_integrity_verified"):
                    heuristic_indicators.append("GHIDRA_EXPORT_SELF_ASSERTED_HASH_ONLY")
            elif p_stat == "HEURISTIC_NAME_MATCH":
                heuristic_indicators.append("GHIDRA_EXPORT_MATCHED_BY_HEURISTIC_FILENAME_ONLY")
            elif p_stat in ("PROVENANCE_HASH_MISMATCH", "PROVENANCE_NAME_MISMATCH", "PROVENANCE_CONTENT_TAMPERED", "UNVERIFIED_NO_METADATA"):
                heuristic_indicators.append(f"GHIDRA_PROVENANCE_MISMATCH_QUARANTINED:{p_stat}")

        if ghidra_cg and ghidra_cg.get("status") == "ok":
            fn_cnt = ghidra_cg.get("functions_indexed", 0)
            observed_facts.append(f"Ghidra call graph indexed {fn_cnt} functions")
        else:
            recommended_next_tools.append("bintra_ghidra_analyze")

        # Deduplicate preserving order
        dedup_tools = list(dict.fromkeys(recommended_next_tools))

        return {
            "observed_facts": observed_facts,
            "heuristic_indicators": heuristic_indicators,
            "recommended_next_steps": dedup_tools,
        }

    @classmethod
    def generate_markdown_report(cls, triage_data: Dict[str, Any]) -> str:
        """
        Generates an authoritative, deterministic GitHub-flavored Markdown dossier
        directly from the unified triage dictionary. Guarantees 1:1 factual
        consistency with JSON evidence without human divergence.
        """
        target_file = triage_data.get("target_file", "UNKNOWN")
        target_sha256 = triage_data.get("target_sha256", "UNKNOWN")
        file_name = triage_data.get("file_name", os.path.basename(str(target_file)))
        overall_status = triage_data.get("status", "UNKNOWN")
        artifacts = triage_data.get("artifacts", {})
        summary = triage_data.get("summary", {})

        pe_inspect = artifacts.get("binary_inspection") or {}
        sig_res = artifacts.get("signature_intelligence") or {}
        slack_res = artifacts.get("slack_and_overlay") or {}
        sensory_res = artifacts.get("sensory_perception") or {}
        hybrid_res = artifacts.get("embedded_ai_scan") or {}

        lines = []
        lines.append(f"# Bintra Binary Triage Forensic Dossier: `{file_name}`\n")
        lines.append("> [!IMPORTANT]")
        lines.append("> Generated deterministically by Bintra BinaryTriageOrchestrator.")
        lines.append(f"> Epistemic Classification: `{triage_data.get('epistemic_classification', 'UNIFIED_BINARY_TRIAGE')}`\n")
        
        lines.append("## 1. Target Inventory & Hashing\n")
        lines.append("| Property | Forensic Value |")
        lines.append("| :--- | :--- |")
        lines.append(f"| **Target Path** | `{target_file}` |")
        lines.append(f"| **SHA-256** | `{target_sha256}` |")
        lines.append(f"| **Triage Status** | `{str(overall_status).upper()}` |")
        arch = pe_inspect.get("format") or pe_inspect.get("pe_type") or pe_inspect.get("architecture") or "N/A"
        lines.append(f"| **Architecture / Format** | `{arch}` |\n")

        # Mitigations
        mit = pe_inspect.get("windows_security_mitigations") or pe_inspect.get("mitigations") or {}
        if isinstance(mit, dict) and mit:
            lines.append("## 2. Windows Exploit Mitigations\n")
            lines.append("| Mitigation | State |")
            lines.append("| :--- | :---: |")
            for k, v in mit.items():
                state = "ENABLED (Protected)" if v else "DISABLED (Exposed)"
                lines.append(f"| `{k}` | {state} |")
            lines.append("")

        # Digital Trust
        if sig_res and isinstance(sig_res, dict):
            lines.append("## 3. Digital Signature & Authenticode Verification\n")
            lines.append("| Attribute | State |")
            lines.append("| :--- | :--- |")
            lines.append(f"| **Trust Status** | `{sig_res.get('trust_status', 'UNKNOWN')}` |")
            lines.append(f"| **Is Verified** | `{bool(sig_res.get('is_verified', False))}` |")
            lines.append(f"| **Signer Subject** | `{sig_res.get('signer_subject', 'N/A')}` |")
            lines.append(f"| **Catalog Verified** | `{sig_res.get('is_catalog_signed', False)}` |\n")

        # Slack & Overlay
        if slack_res and isinstance(slack_res, dict):
            lines.append("## 4. Binary Slack Space & Overlay Forensics\n")
            lines.append("| Property | Value |")
            lines.append("| :--- | :--- |")
            lines.append(f"| **Has Trailing Slack** | `{slack_res.get('has_trailing_slack', False)}` |")
            lines.append(f"| **Slack Bytes Count** | `{slack_res.get('slack_bytes_count', 0)}` bytes |")
            lines.append(f"| **Slack Classification** | `{slack_res.get('slack_type', 'N/A')}` |")
            lines.append(f"| **Diagnostic Note** | {slack_res.get('diagnostic_note', 'N/A')} |\n")

        # Sensory Cortex Perception
        if sensory_res and isinstance(sensory_res, dict) and sensory_res.get("senses"):
            lines.append("## 5. Sensory Cortex Perception (10 Metaphorical Senses)\n")
            lines.append("| Sense | Status | Telemetry Highlights |")
            lines.append("| :--- | :--- | :--- |")
            for s_key, s_val in sensory_res.get("senses", {}).items():
                if not isinstance(s_val, dict):
                    continue
                tele = s_val.get("telemetry") if isinstance(s_val.get("telemetry"), dict) else {}
                highlights = "; ".join(
                    f"{tk}={tv}" for tk, tv in list(tele.items())[:3]
                ) if tele else "N/A"
                lines.append(f"| {s_val.get('name_en', s_key)} | `{'ACTIVE' if s_val.get('present') else 'INACTIVE'}` | {highlights} |")
            lines.append("")

        # Embedded Neural Inference Assets
        if hybrid_res and isinstance(hybrid_res, dict) and (
            hybrid_res.get("is_hybrid_binary") or hybrid_res.get("embedded_logic_assets_count")
        ):
            lines.append("## 6. Embedded Neural Inference Assets (Hybrid Dissection)\n")
            lines.append("| Asset | Kind | Confidence | Offset | Details |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for f_item in hybrid_res.get("findings", []) or []:
                if not isinstance(f_item, dict):
                    continue
                details = str(f_item.get("details", "")).replace("|", "\\|")
                lines.append(
                    f"| {f_item.get('description', f_item.get('framework', f_item.get('type', 'AI asset')))} "
                    f"| `{f_item.get('kind', f_item.get('type', 'ASSET'))}` "
                    f"| `{f_item.get('confidence', 'N/A')}` "
                    f"| `{f_item.get('offset', f_item.get('file_offset', 'N/A'))}` "
                    f"| {details} |"
                )
            lines.append("")

        # Observed Facts & Recommendations
        facts = summary.get("observed_facts", [])
        if facts:
            lines.append("## 7. Authoritative Observed Facts\n")
            for f in facts:
                lines.append(f"* {f}")
            lines.append("")

        heuristics = summary.get("heuristic_indicators", [])
        if heuristics:
            lines.append("## 8. Heuristic Indicators & Anomalies\n")
            for h in heuristics:
                lines.append(f"* `{h}`")
            lines.append("")

        recs = summary.get("recommended_next_steps", [])
        if recs:
            lines.append("## 9. Recommended Next Diagnostic Actions\n")
            for r in recs:
                lines.append(f"* `{r}`")
            lines.append("")

        return "\n".join(lines)
