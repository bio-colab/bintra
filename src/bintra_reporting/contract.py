"""Versioned JSON reports. Derive execution from the unabridged producer result."""
import json
from . import failure_kind, signals_failure
from .catalog import COMMANDS, selected_tools

EXECUTION = (
    "completed",
    "failed",
    "denied",
    "skipped",
)
COVERAGE = (
    "complete",
    "partial",
    "none",
    "not_applicable",
)
ISSUES = (
    "access_denied",
    "empty_result",
    "execution_failed",
    "timeout",
    "sharing_violation",
    "lock_violation",
    "fault_context_unavailable",
    "nonzero_exit",
    "output_limit_exceeded",
    "comparison_input_unavailable",
    "skipped",
    "not_applicable",
    "dry_run",
    "partial",
    "unsupported",
    "unavailable",
    "not_found",
    "elevation_required",
    "queued",
    "running",
    "stopping",
    "warning",
    "non_elevated",
    "capture_start_failed",
    "no_native_events_observed",
    "semantic_similarity_unknown",
    "pe_no_sections",
    "managed_binding_unverified",
    "all_stages_skipped",
    "entropy_source_conflict",
    "status_unknown",
)

def issue_code(code):
    if code in ("partial_success", "partial_aborted"):
        return "partial"
    if isinstance(code, str) and code in ISSUES:
        return code
    return "execution_failed"


DATA_FIELDS = {
    "bintra_list_capabilities": {"total_tools": "integer", "tools": "array", "host_os": "string"},
    "bintra_sensory_audit": {"senses": "object", "overall_sensory_efficiency": ["number", "null"]},
    "bintra_inspect_binary": {"file_size": "integer", "format": "string", "sha256": ["string", "null"]},
    "bintra_win_catalog_cmd": {"commands_count": "integer", "commands": "array"},
    "bintra_ghidra_headless": {"exit_code": "integer", "is_error": "boolean"},

    "bintra_binary_diff": {
        "identical_bytes": ["boolean", "null"],
        "pe_semantic_similarity": ["number", "null"],
        "similarity_scope": "string",
        "behavioral_equivalence_established": "boolean",
        "behavior": {"type": "object", "required": ["method", "status", "inputs", "executed"],
                     "properties": {"method": {"const": "static_cil_int32"}, "executed": {"const": False},
                                    "status": {"enum": ["predicted", "unsupported", "input_changed"]},
                                    "inputs": {"type": "array", "items": {"type": "integer"}},
                                    "outputs": {"type": "array", "items": {"type": "array", "items": {"type": "integer"}}},
                                    "different_inputs": {"type": "array", "items": {"type": "integer"}}}},
    },
    "bintra_resolve_dependencies": {
        "managed": ["object", "null"], "verdict": "string",
        "missing_dlls_count": "integer", "resolved_dlls_count": "integer",
    },
    "bintra_etw_capture": {
        "observation": "object", "event_sources": "object",
        "session_info": "object", "stop_info": "object",
    },
    "bintra_triage_binary": {
        "stage_statuses": "object", "summary": "object",
        "artifacts": "object", "dry_run": "boolean",
    },
}


def active(command):
    return COMMANDS.get(command) in selected_tools()


def classify_exception(payload, exc):
    """Preserve Windows sharing errors even when Python maps them to PermissionError."""
    from security import SecurityViolationError
    from security.file_metadata import file_error

    if isinstance(exc, OSError):
        payload.update(file_error(exc))
    if isinstance(exc, SecurityViolationError) or payload.get("error_category") == "access_denied":
        payload["decision"] = "DENY"


def object_data(value):
    if isinstance(value, list):
        return {"items": value}
    if not isinstance(value, dict):
        raise TypeError("Expected an object or array result")
    return value


def output_schema(tool):
    types = {"status": "string", **DATA_FIELDS.get(tool, {})}
    fields = {
        "schema_version": {"const": "1.0"},
        "tool": {"const": tool},
        "execution": {"enum": list(EXECUTION)},
        "coverage": {"enum": list(COVERAGE)},
        "data": {"type": "object", "properties": {
            key: dtype if isinstance(dtype, dict) else {"type": dtype} for key, dtype in types.items()
        }},
        "issues": {"type": "array", "items": {
            "type": "object", "required": ["code"], "properties": {"code": {"enum": list(ISSUES)}}}},
        "evidence": {"type": "array", "items": {
            "type": "object", "required": ["source", "kind"],
            "properties": {"source": {"type": "string"}, "kind": {"enum": ["observed", "derived"]}}}},
        "view": {"type": "object", "required": ["mode", "omissions"], "properties": {
            "mode": {"enum": ["full", "compact", "summary"]},
            "omissions": {"type": "array", "items": {"type": "object", "required": ["path", "reason"]}}}},
    }
    required = list(fields)
    fields["limits"] = {"type": "array", "items": {"type": "string"}}
    return {"type": "object", "required": required, "properties": fields}


def etw_observation(report, session):
    sources = report.get("event_sources") or {}
    native = sources.get("etw_native", 0)
    return {
        "native_event_count": native,
        "module_snapshot_count": sources.get("toolhelp_module_baseline", 0),
        "native_consumer_active": session.get("etw_native_consumer_active", False),
        "coverage": "native_events_observed" if native else (
            "fallback_only" if any(sources.values()) else "no_evidence"
        ),
    }


def _omissions(raw, shown, path="/data"):
    if raw is shown:
        return
    if isinstance(raw, dict) and isinstance(shown, dict):
        for key, value in raw.items():
            pointer = path + "/" + str(key).replace("~", "~0").replace("/", "~1")
            if key not in shown:
                yield {"path": pointer, "reason": "summary"}
            else:
                yield from _omissions(value, shown[key], pointer)
    elif isinstance(raw, list) and isinstance(shown, list):
        if len(shown) < len(raw):
            yield {"path": path, "reason": "limit", "total": len(raw),
                   "shown": len(shown), "omitted": len(raw) - len(shown)}
        for i, (before, after) in enumerate(zip(raw, shown)):
            yield from _omissions(before, after, f"{path}/{i}")


def report(tool, raw, shown=None, mode="full"):
    raw = object_data(raw)
    data = raw if shown is None else object_data(shown)
    status = str(raw.get("status", "")).lower()
    issues, evidence, limits = [], [], []
    execution, coverage = "completed", "complete"
    failure = failure_kind(raw)
    if not raw:
        execution, coverage = "failed", "none"
        issues.append({"code": "empty_result"})
    elif failure or (not status and raw.get("error") and "data" not in raw):
        execution, coverage = failure or "failed", "none"
        code = raw.get("error_category") or raw.get("error_code")
        if not isinstance(code, str) or not code:
            code = status if status not in ("", "success", "ok") else "execution_failed"
        issues.append({"code": "access_denied" if execution == "denied" else code})
    elif status in ("skipped", "not_applicable") or raw.get("dry_run"):
        execution = "skipped"
        coverage = "not_applicable" if status == "not_applicable" else "none"
        issues.append({"code": "dry_run" if raw.get("dry_run") else status})
    else:
        if status in ("partial", "partial_success", "partial_aborted"):
            coverage = "partial"
            issues.append({"code": status})
        elif status in ("unsupported", "unavailable", "not_found", "elevation_required"):
            coverage = "none"
            issues.append({"code": status})
        elif status in ("queued", "running", "stopping", "warning", "non_elevated"):
            coverage = "partial"
            issues.append({"code": status})
        elif status not in ("", "success", "ok", "completed", "validated", "matched", "cached", "stopped"):
            coverage = "partial"
            issues.append({"code": "status_unknown"})
        if tool == "bintra_deobfuscate_binary" and raw.get("analysis_coverage") == "none":
            coverage = "none"
            issues.append({"code": "unavailable"})
        if tool == "bintra_process_resource_audit" and coverage == "complete":
            counts = raw.get("telemetry_counts") or {}
            if raw.get("telemetry_status") == "partial" or any(k != "success" and v for k, v in counts.items()):
                coverage = "partial"
                issues.append({"code": "partial"})
        if tool == "bintra_driver_audit" and coverage == "complete" and raw.get("unresolved_files"):
            coverage = "partial"
            issues.append({"code": "partial"})
        if tool == "bintra_inspect_binary":
            if raw.get("format") == "PE" and raw.get("sections_count") == 0:
                coverage = "partial"
                issues.append({"code": "pe_no_sections"})
                if raw.get("address_mapping") == "INFERRED_FLAT_PE32":
                    limits.append("address_mapping_inferred")
            if raw.get("format") == "PE" or raw.get("scope") == "STATIC_PE_IMPORT_NAMES":
                limits.append("runtime_dependencies_unverified")
        if tool == "bintra_etw_capture":
            observation = raw.get("observation") or etw_observation(raw, raw.get("session_info") or {})
            if observation["module_snapshot_count"]:
                evidence.append({"source": "toolhelp_module_baseline", "kind": "observed"})
            if signals_failure(raw.get("session_info")) and observation["coverage"] == "no_evidence":
                execution, coverage = "failed", "none"
                issues.append({"code": "capture_start_failed"})
            elif observation["native_event_count"]:
                evidence.append({"source": "etw_native", "kind": "observed"})
            else:
                coverage = "none" if observation["coverage"] == "no_evidence" else "partial"
                issues.append({"code": "no_native_events_observed"})
                limits.append("inactivity_not_established")
        elif tool == "bintra_crash_rca":
            limits.append("fault_location_not_cause")
            window = raw.get("disassembly_window")
            if isinstance(window, dict) and window.get("available") is False:
                coverage = "partial"
                issues.append({"code": "fault_context_unavailable"})
        elif tool == "bintra_binary_diff":
            behavior = raw.get("behavior") or {}
            if behavior.get("status") == "predicted":
                evidence.append({"source": "static_cil_int32", "kind": "derived"})
            elif behavior.get("status") == "unsupported":
                coverage = "partial"
                issues.append({"code": "unsupported", "field": "/data/behavior"})
            if raw.get("behavioral_equivalence_established") is False:
                limits.append("behavioral_equivalence_unverified")
            if raw.get("similarity_scope"):
                evidence.append({"source": raw["similarity_scope"], "kind": "derived"})
            if raw.get("similarity_scope") and raw.get("pe_semantic_similarity") is None:
                coverage = "partial"
                issues.append({"code": "semantic_similarity_unknown", "field": "/data/pe_semantic_similarity"})
        elif tool == "bintra_resolve_dependencies" and raw.get("managed") is not None:
            coverage = "partial"
            issues.append({"code": "managed_binding_unverified"})
            managed = raw["managed"]
            if isinstance(managed, dict):
                states = {ref.get("state") for ref in managed.get("references") or []
                          if isinstance(ref, dict) and ref.get("name") != "mscorlib"}
                for state in ("not_found_locally", "architecture_mismatch", "local_candidate"):
                    if state in states:
                        evidence.append({"source": "local_assembly_references", "kind": "derived",
                                         "finding": state})
        elif tool == "bintra_triage_binary":
            stages = raw.get("stage_statuses") or {}
            if stages and all(s.get("status") == "skipped" for s in stages.values()):
                execution, coverage = "skipped", "none"
                issues.append({"code": "all_stages_skipped"})
            if "ENTROPY_SOURCE_CONFLICT" in (raw.get("summary") or {}).get("heuristic_indicators", []):
                issues.append({"code": "entropy_source_conflict"})
                if coverage == "complete":
                    coverage = "partial"
    for issue in issues:
        issue["code"] = issue_code(issue["code"])
    result = {"schema_version": "1.0", "tool": tool, "execution": execution,
              "coverage": coverage, "issues": issues, "evidence": evidence, "data": data,
              "view": {"mode": mode, "omissions": list(_omissions(raw, data))}}
    if limits:
        result["limits"] = limits
    return result


def cli_result(command, raw, shown=None):
    if not active(command):
        return raw if shown is None else shown
    return _cli_report(command, raw, shown)


def _cli_report(command, raw, shown):
    if command == "win-cmd" and isinstance(raw, list):
        raw = catalog_result(raw)
    return report(COMMANDS[command], raw, shown, "summary" if shown is not None else "full")


def catalog_result(commands):
    return {"status": "success", "action": "list", "commands_count": len(commands), "commands": commands}


def render(command, raw, *, shown=None, **legacy_options):
    """Preserve legacy formatting. Use one JSON representation for all v1 commands."""
    if not active(command):
        return json.dumps(raw if shown is None else shown, **legacy_options)
    return serialize(_cli_report(command, raw, shown), pretty=True)


def serialize(data, pretty=False):
    options = {"indent": 2} if pretty else {"separators": (",", ":")}
    return json.dumps(data, ensure_ascii=False, **options)
