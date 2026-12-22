#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bintra Native Model Context Protocol (MCP) Server.
Standard JSON-RPC 2.0 stdio server providing agent-native reverse engineering
tools for AI models (Antigravity, Claude Code, Codex, Cursor, Devin, etc.).

Zero external dependencies: runs on Python standard library + numpy.
Protocol Versions: 2024-11-05 through 2026-07-28 (stateless DiscoverResult + per-request _meta).
"""

import os
import sys
import json
import traceback
from bintra_reporting import signals_failure, contract
from token_telemetry import (
    TokenSessionTracker,
    compact_tool_schema,
    estimate_tokens,
    prune_payload,
)
from typing import Dict, Any, List, Optional
from pathlib import Path

# Add src to sys.path
SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from bintra_mcp import agent_transport
from bintra_mcp.config import (  # noqa: E402,F401  (public re-exports)
    DEFAULT_PROTOCOL_VERSION, LATEST_PROTOCOL_VERSION, MCP_PROMPTS, MCP_RESOURCES,
    MCP_TOOL_PROFILES, PROTOCOL_VERSION, SERVER_NAME, SERVER_VERSION, SIDE_EFFECT_CAPABLE_TOOLS,
    SUPPORTED_PROTOCOL_VERSIONS, TARGET_PATH_ARG_KEYS, TOOL_SECURITY_METADATA,
    TOOLS_LIST_PAGE_SIZE, WORKFLOW_PLAYBOOKS,
)
from bintra_mcp.tool_schemas import TOOLS_REGISTRY  # noqa: E402,F401  (public re-export)
from bintra_mcp.tools import (  # noqa: E402
    TOOL_HANDLERS, BinaryToolsMixin, DevicesToolsMixin, ForensicsToolsMixin, GhidraToolsMixin,
    RuntimeTelemetryToolsMixin, WeightsToolsMixin, WindowsHostToolsMixin,
)


class BintraMcpServer(
    BinaryToolsMixin, WeightsToolsMixin, GhidraToolsMixin, WindowsHostToolsMixin,
    DevicesToolsMixin, RuntimeTelemetryToolsMixin, ForensicsToolsMixin,
):
    """Standard MCP Stdio JSON-RPC Server."""

    def __init__(
        self,
        workspace_root: Optional[str] = None,
        allowed_workspace_roots: Optional[List[str]] = None,
    ):
        self.report_tools = contract.selected_tools()
        self.handlers = {
            "initialize": self.handle_initialize,
            "notifications/initialized": self.handle_initialized_notification,
            "server/discover": self.handle_server_discover,
            "mcp/discover": self.handle_server_discover,
            "discovery": self.handle_server_discover,
            "tools/list": self.handle_tools_list,
            "tools/call": self.handle_tools_call,
            "resources/list": self.handle_resources_list,
            "resources/read": self.handle_resources_read,
            "prompts/list": self.handle_prompts_list,
            "prompts/get": self.handle_prompts_get,
            "ping": self.handle_ping,
        }
        self._tool_schemas = {
            t["name"]: t.get("inputSchema", {})
            for t in TOOLS_REGISTRY
        }
        self.token_tracker = TokenSessionTracker(model=os.environ.get("BINTRA_MODEL_PRICING", "claude-3.5-sonnet"))
        self._legacy_session_active: bool = False
        self.current_client_capabilities: Dict[str, Any] = {}
        self.current_client_info: Optional[Dict[str, Any]] = None
        self._audit_integrity_violation: Optional[str] = None
        from security import PathIdentity, TargetScope, AuditLogger, AuditIntegrityError
        try:
            AuditLogger.ensure_chain_continuity(rotate_on_corrupt=False)
        except AuditIntegrityError as audit_int_err:
            # Fail closed for integrity preservation: never rotate away tamper evidence silently.
            self._audit_integrity_violation = str(audit_int_err)
            AuditLogger.mark_tampered(str(audit_int_err))
        from security.config import default_workspace_dir
        default_ws = default_workspace_dir()
        configured_ws = workspace_root or os.environ.get("BINTRA_MCP_WORKSPACE")
        chosen_ws = configured_ws or default_ws
        self._uses_default_root = not configured_ws
        os.makedirs(chosen_ws, exist_ok=True)
        can_host_ws = PathIdentity.canonicalize(chosen_ws)
        unsafe_reason = TargetScope._is_unsafe_workspace_root(can_host_ws)
        if unsafe_reason:
            raise PermissionError(
                f"UNSAFE_WORKSPACE_ROOT ({unsafe_reason}): Host MCP workspace '{can_host_ws}' is unsafe."
            )
        self._host_workspace = can_host_ws

        raw_allowed = [can_host_ws]
        if allowed_workspace_roots:
            raw_allowed.extend(allowed_workspace_roots)
        env_allowed = os.environ.get("BINTRA_MCP_ALLOWED_WORKSPACES", "")
        if env_allowed:
            raw_allowed.extend([p.strip() for p in env_allowed.split(os.pathsep) if p.strip()])
        self._allowed_workspace_roots: List[str] = []
        for root in raw_allowed:
            if not root:
                continue
            can_root = PathIdentity.canonicalize(root)
            if not TargetScope._is_unsafe_workspace_root(can_root) and can_root not in self._allowed_workspace_roots:
                self._allowed_workspace_roots.append(can_root)

    def _resolve_server_workspace(self, args: Dict[str, Any]) -> str:
        """
        Derives the active workspace server-side.
        Rejects untrusted client-supplied workspace_dir overrides unless explicitly
        inside host-authorized workspace roots.
        """
        from security import PathIdentity, SecurityViolationError, AuditLogger, TargetScope
        client_ws = args.get("workspace_dir") or args.get("workspace")
        if not client_ws:
            return self._host_workspace
        try:
            can_client_ws = PathIdentity.canonicalize(str(client_ws))
        except Exception as exc:
            raise SecurityViolationError(f"UNTRUSTED_WORKSPACE_OVERRIDE: Invalid workspace '{client_ws}': {exc}")

        if not TargetScope._is_unsafe_workspace_root(can_client_ws):
            for allowed_root in self._allowed_workspace_roots:
                if PathIdentity.is_same_file(can_client_ws, allowed_root) or PathIdentity.is_within_directory(can_client_ws, allowed_root):
                    return can_client_ws

        AuditLogger.log_decision(
            component="mcp_server",
            operation="workspace_override",
            target=str(client_ws),
            decision="DENY",
            reason="UNTRUSTED_WORKSPACE_OVERRIDE",
            requested_capability="cap.workspace.write",
            result="DENIED",
        )
        raise SecurityViolationError(
            f"UNTRUSTED_WORKSPACE_OVERRIDE: Client-supplied workspace '{client_ws}' is not authorized by host MCP configuration."
        )

    @staticmethod
    def _matches_json_type(val: Any, json_type: Any) -> bool:
        types = json_type if isinstance(json_type, (list, tuple)) else [json_type]
        for t in types:
            if t == "string" and isinstance(val, str):
                return True
            if t == "integer" and isinstance(val, int) and not isinstance(val, bool):
                return True
            if t == "number" and isinstance(val, (int, float)) and not isinstance(val, bool):
                return True
            if t == "boolean" and isinstance(val, bool):
                return True
            if t == "array" and isinstance(val, list):
                return True
            if t == "object" and isinstance(val, dict):
                return True
            if t == "null" and val is None:
                return True
        return False

    def _validate_tool_arguments(self, tool_name: str, args: Any) -> None:
        """Validates tool arguments strictly against declared JSON inputSchema (required, types, enums, and no unknown fields)."""
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise ValueError(f"Invalid arguments for '{tool_name}': expected JSON object matching inputSchema.")
        schema = self._tool_schemas.get(tool_name)
        if not schema:
            return
        required = schema.get("required", [])
        missing = [req for req in required if req not in args or args[req] is None]
        if missing:
            raise ValueError(
                f"Missing required parameter(s) for '{tool_name}': {', '.join(missing)}."
            )
        props = schema.get("properties", {})
        unknown = [k for k in args.keys() if k not in props and k not in ("workspace_dir", "compact", "summary_only", "max_list_items")]
        if unknown:
            raise ValueError(
                f"Unknown parameter(s) for '{tool_name}': {', '.join(sorted(unknown))}."
            )
        for key, val in args.items():
            if key not in props or val is None:
                continue
            spec = props[key]
            expected_type = spec.get("type")
            if expected_type and not self._matches_json_type(val, expected_type):
                raise ValueError(
                    f"Invalid type for parameter '{key}' in '{tool_name}': "
                    f"expected {expected_type}, got {type(val).__name__}."
                )
            if expected_type == "array" and isinstance(spec.get("items"), dict) and spec["items"].get("type"):
                item_type = spec["items"]["type"]
                for idx, elem in enumerate(val):
                    if not self._matches_json_type(elem, item_type):
                        raise ValueError(
                            f"Invalid item type at '{key}[{idx}]' in '{tool_name}': "
                            f"expected {item_type}, got {type(elem).__name__}."
                        )
            allowed = spec.get("enum")
            if allowed and val not in allowed:
                raise ValueError(
                    f"Invalid value for parameter '{key}' in '{tool_name}': "
                    f"expected one of {allowed}, got {val!r}."
                )

    def handle_initialize(self, params: Dict[str, Any]) -> Dict[str, Any]:
        req_ver = None
        if isinstance(params, dict):
            req_ver = params.get("io.modelcontextprotocol/protocolVersion") or params.get("protocolVersion")
            init_caps = params.get("capabilities")
            if isinstance(init_caps, dict):
                self.current_client_capabilities = init_caps
            init_info = params.get("clientInfo")
            if isinstance(init_info, dict):
                self.current_client_info = init_info
        if req_ver is not None:
            if req_ver in SUPPORTED_PROTOCOL_VERSIONS:
                negotiated_version = req_ver
            else:
                # Per MCP 2026-07-28 specification: explicitly reject unsupported protocol versions!
                raise ValueError(
                    f"Unsupported protocol version: '{req_ver}'. "
                    f"Supported versions: {SUPPORTED_PROTOCOL_VERSIONS}"
                )
        else:
            negotiated_version = DEFAULT_PROTOCOL_VERSION

        self._legacy_session_active = True
        return self._decorate_result({
            "protocolVersion": negotiated_version,
            "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
            "supportedVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
            "capabilities": {
                "tools": {
                    "listChanged": False
                },
                "resources": {
                    "subscribe": False,
                    "listChanged": False
                },
                "prompts": {
                    "listChanged": False
                }
            },
            "instructions": (
                "Read-only by default reverse engineering and Windows forensics MCP server. "
                "Dual-era compatible (legacy initialize and 2026-07-28 stateless server/discover + _meta). "
                "Mutations are strictly confined to authorized host workspaces."
            ),
            "serverInfo": {
                "name": SERVER_NAME,
                "version": SERVER_VERSION
            }
        })

    @staticmethod
    def _decorate_result(
        result: Dict[str, Any],
        ttl_ms: Optional[int] = None,
        cache_scope: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Adds MCP 2026-07-28 Result base fields (`resultType`, `_meta.serverInfo`, and cache hints)."""
        out = dict(result)
        out.setdefault("resultType", "complete")
        if ttl_ms is not None:
            out["ttlMs"] = ttl_ms
        if cache_scope is not None:
            out["cacheScope"] = cache_scope
        meta = dict(out.get("_meta") or {}) if isinstance(out.get("_meta"), dict) else {}
        meta.setdefault(
            "io.modelcontextprotocol/serverInfo",
            {"name": SERVER_NAME, "version": SERVER_VERSION},
        )
        out["_meta"] = meta
        return out

    def handle_server_discover(self, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Stateless MCP 2026-07-28 DiscoverResult handler."""
        self._capture_client_meta(params if isinstance(params, dict) else None)
        return self._decorate_result(
            {
                "name": SERVER_NAME,
                "version": SERVER_VERSION,
                "protocolVersion": LATEST_PROTOCOL_VERSION,
                "supportedVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
                "instructions": (
                    "Bintra MCP server: send stateless requests with _meta.io.modelcontextprotocol/protocolVersion "
                    "(or legacy initialize). File mutations stay strictly confined to authorized workspace directories."
                ),
                "serverInfo": {
                    "name": SERVER_NAME,
                    "version": SERVER_VERSION,
                },
            },
            ttl_ms=3600000,
            cache_scope="public",
        )

    def _capture_client_meta(
        self,
        meta_container: Optional[Dict[str, Any]],
        msg_container: Optional[Dict[str, Any]] = None,
        *,
        strict_validate: bool = False,
    ) -> Optional[str]:
        """Extract and validate MCP 2026-07-28 _meta protocolVersion, clientCapabilities, and clientInfo."""
        raw_meta = meta_container.get("_meta") if isinstance(meta_container, dict) else None
        if raw_meta is None and isinstance(msg_container, dict):
            raw_meta = msg_container.get("_meta")
        if raw_meta is None:
            return None
        if not isinstance(raw_meta, dict):
            raise ValueError("Invalid _meta: expected JSON object.")

        req_ver = raw_meta.get("io.modelcontextprotocol/protocolVersion") or raw_meta.get("protocolVersion")
        if "io.modelcontextprotocol/clientCapabilities" in raw_meta:
            client_caps = raw_meta.get("io.modelcontextprotocol/clientCapabilities")
        elif "clientCapabilities" in raw_meta:
            client_caps = raw_meta.get("clientCapabilities")
        else:
            client_caps = None

        if client_caps is not None and not isinstance(client_caps, dict):
            raise ValueError("Invalid _meta.io.modelcontextprotocol/clientCapabilities: expected JSON object.")

        if strict_validate and req_ver == "2026-07-28" and client_caps is None:
            # Per schema/2026-07-28 RequestMetaObject: io.modelcontextprotocol/clientCapabilities is required.
            raise ValueError(
                "Invalid _meta: 'io.modelcontextprotocol/clientCapabilities' is required for MCP protocolVersion 2026-07-28."
            )

        client_info = raw_meta.get("io.modelcontextprotocol/clientInfo") or raw_meta.get("clientInfo")
        if client_info is not None and not isinstance(client_info, dict):
            raise ValueError("Invalid _meta.io.modelcontextprotocol/clientInfo: expected JSON object.")

        # Per MCP 2026-07-28: servers MUST NOT infer per-request capabilities from prior requests.
        if not self._legacy_session_active:
            self.current_client_capabilities = dict(client_caps) if isinstance(client_caps, dict) else {}
            self.current_client_info = dict(client_info) if isinstance(client_info, dict) else None
        else:
            if isinstance(client_caps, dict):
                self.current_client_capabilities = client_caps
            if isinstance(client_info, dict):
                self.current_client_info = client_info
        return req_ver

    def handle_initialized_notification(self, params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        return None

    def handle_ping(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._decorate_result({})

    MCP_TOOL_PROFILES = MCP_TOOL_PROFILES
    TOOLS_LIST_PAGE_SIZE = TOOLS_LIST_PAGE_SIZE
    MCP_RESOURCES = MCP_RESOURCES
    MCP_PROMPTS = MCP_PROMPTS
    TOOL_SECURITY_METADATA = TOOL_SECURITY_METADATA
    SIDE_EFFECT_CAPABLE_TOOLS = SIDE_EFFECT_CAPABLE_TOOLS

    def handle_tools_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        params = params or {}
        profile = (params.get("profile") or os.environ.get("BINTRA_MCP_PROFILE", "all")).lower()
        compact = (
            bool(params["compact"])
            if "compact" in params
            else (os.environ.get("BINTRA_MCP_COMPACT_SCHEMAS") == "1")
        )
        tools = TOOLS_REGISTRY
        if profile in self.MCP_TOOL_PROFILES:
            allowed = self.MCP_TOOL_PROFILES[profile]
            tools = [t for t in TOOLS_REGISTRY if t["name"] in allowed]
        elif profile == "windows":
            tools = [t for t in TOOLS_REGISTRY if t["name"] not in self.MCP_TOOL_PROFILES["neural"] or t["name"] == "bintra_list_capabilities"]

        # MCP 2025-06-18 pagination: when the client supplies an opaque cursor,
        # serve a fixed-size page and advertise nextCursor while more tools remain.
        # Without a cursor the full (possibly profile-filtered) list is returned in
        # one page for backward compatibility with older clients.
        offset = 0
        cursor = params.get("cursor")
        if cursor is not None:
            if not isinstance(cursor, str) or not cursor.isdigit():
                raise ValueError(
                    f"Invalid tools/list cursor: {cursor!r}. Use the opaque nextCursor value returned by a previous page."
                )
            offset = int(cursor)
            if offset < 0 or offset >= len(tools):
                raise ValueError(f"tools/list cursor out of range: {cursor!r}")
        page = tools[offset : offset + self.TOOLS_LIST_PAGE_SIZE] if cursor is not None else tools
        next_offset = offset + self.TOOLS_LIST_PAGE_SIZE if cursor is not None else 0

        shared = None
        if agent_transport.requested(params):
            shared = agent_transport.shared_schema(t["name"] for t in page if t["name"] in self.report_tools)
        enriched_tools = []
        for t in page:
            item = compact_tool_schema(t) if compact else dict(t)
            item["annotations"] = self._derive_tool_annotations(item["name"])
            if item["name"] in self.report_tools:
                if shared:
                    item.pop("outputSchema", None)
                else:
                    item["outputSchema"] = contract.output_schema(item["name"])
            enriched_tools.append(item)

        base_tok = estimate_tokens(TOOLS_REGISTRY)
        act_tok = estimate_tokens(enriched_tools) + (estimate_tokens(shared) if shared else 0)
        self.token_tracker.record_schema_footprint(act_tok, base_tok)
        result: Dict[str, Any] = {
            "tools": enriched_tools
        }
        if shared:
            result["_meta"] = {agent_transport.KEY: shared}
        if cursor is not None and next_offset < len(tools):
            result["nextCursor"] = str(next_offset)
        return self._decorate_result(result, ttl_ms=3600000, cache_scope="private" if shared else "public")

    @classmethod
    def _derive_tool_annotations(cls, tool_name: str) -> Dict[str, Any]:
        """Derives authoritative MCP Tool Annotations from TOOL_SECURITY_METADATA."""
        sec = cls.TOOL_SECURITY_METADATA.get(tool_name, ("cap.file.read", "READ", None))
        cap_val, mode, _ = sec
        is_read_only = (
            mode in ("READ", "QUERY")
            and tool_name not in cls.SIDE_EFFECT_CAPABLE_TOOLS
            and cap_val not in (
                "cap.workspace.write",
                "cap.ghidra.headless_exec",
                "cap.ghidra.project_mutate",
                "cap.binary.patch",
            )
        )
        is_destructive = not is_read_only and (
            cap_val in ("cap.workspace.write", "cap.binary.patch")
            or any(kw in tool_name for kw in ("patch", "modify", "mutate"))
        )
        return {
            "readOnlyHint": is_read_only,
            "destructiveHint": is_destructive,
            "idempotentHint": is_read_only,
            "openWorldHint": False,
        }

    def handle_resources_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._decorate_result({"resources": list(self.MCP_RESOURCES)}, ttl_ms=3600000, cache_scope="public")

    def handle_resources_read(self, params: Dict[str, Any]) -> Dict[str, Any]:
        uri = (params or {}).get("uri")
        if not uri or not isinstance(uri, str):
            raise ValueError("Missing required parameter 'uri' for resources/read.")

        if uri == "bintra://capabilities":
            payload = self.dispatch_tool("bintra_list_capabilities", {"platform_filter": "all"})
        elif uri == "bintra://security/policy":
            from security import ExecutionGuard, PolicyEngine
            from security.capability_registry import PROHIBITED_HAZARDS, CapabilityRegistry
            payload = {
                "host_workspace": self._host_workspace,
                "allowed_workspace_roots": list(self._allowed_workspace_roots),
                "prohibited_hazards": sorted(h.value for h in PROHIBITED_HAZARDS),
                "registered_components_count": len(CapabilityRegistry.COMPONENT_CAPABILITIES),
                "target_immutability": True,
                "policy_fingerprint": PolicyEngine.policy_fingerprint(ExecutionGuard.get_current_scope()),
            }
        elif uri == "bintra://telemetry/session":
            from orchestration import GLOBAL_EXECUTION_EVENT_STREAM
            latest_seq = GLOBAL_EXECUTION_EVENT_STREAM.latest_sequence()
            payload = dict(self.token_tracker.summary())
            payload["orchestration_event_cursor"] = latest_seq
            payload["orchestration_recent_events"] = GLOBAL_EXECUTION_EVENT_STREAM.get_events_since(
                max(0, latest_seq - 20)
            )
        elif uri == "bintra://workflows/playbooks":
            from orchestration import TaskGraph, TaskOrchestrator, TaskStep
            playbook_plans = {}
            for pb_name, pb_tools in WORKFLOW_PLAYBOOKS.items():
                pb_steps = []
                for idx, tool_id in enumerate(pb_tools):
                    t_cap, t_mode, _ = self.TOOL_SECURITY_METADATA.get(tool_id, ("cap.file.read", "READ", None))
                    pb_steps.append(
                        TaskStep(
                            step_id=f"{pb_name}_{idx + 1}_{tool_id}",
                            operation=tool_id,
                            handler_key=tool_id,
                            depends_on=(pb_steps[-1].step_id,) if idx > 0 and tool_id in ("bintra_fuse_evidence", "bintra_ghidra_call_graph", "bintra_ghidra_data_flow") else (),
                            required_capability=t_cap,
                            access_mode=t_mode,
                            metadata={"component": "mcp_server"},
                        )
                    )
                if pb_steps:
                    plan = TaskOrchestrator.validate_plan(
                        operation=pb_name,
                        graph=TaskGraph(goal=f"Playbook {pb_name}", steps=tuple(pb_steps)),
                    )
                    playbook_plans[pb_name] = {
                        "plan_id": plan.plan_id,
                        "plan_hash": plan.plan_hash,
                        "requires_confirmation": plan.requires_confirmation,
                        "predicted_capabilities": list(plan.predicted_capabilities),
                    }
            payload = {"playbooks": WORKFLOW_PLAYBOOKS, "playbook_plans": playbook_plans}
        else:
            raise ValueError(f"Unknown Bintra MCP resource URI: '{uri}'.")

        is_public_resource = uri in ("bintra://capabilities", "bintra://workflows/playbooks")
        return self._decorate_result(
            {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(payload, indent=2, ensure_ascii=False),
                    }
                ],
            },
            ttl_ms=3600000 if is_public_resource else 0,
            cache_scope="public" if is_public_resource else "private",
        )

    def handle_prompts_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return self._decorate_result({"prompts": list(self.MCP_PROMPTS)}, ttl_ms=3600000, cache_scope="public")

    def handle_prompts_get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        params = params or {}
        name = params.get("name")
        p_args = params.get("arguments") or {}
        if not name or not isinstance(name, str):
            raise ValueError("Missing required parameter 'name' for prompts/get.")

        if name == "triage_pe_binary":
            fp = p_args.get("file_path")
            if not fp:
                raise ValueError("Prompt 'triage_pe_binary' requires argument 'file_path'.")
            extra = []
            if p_args.get("dmp_path"):
                extra.append(f"dmp_path='{p_args['dmp_path']}'")
            if p_args.get("ghidra_export_path"):
                extra.append(f"ghidra_export_path='{p_args['ghidra_export_path']}'")
            extra_str = (", " + ", ".join(extra)) if extra else ""
            text = (
                f"Perform a read-only Bintra binary triage on '{fp}'. "
                f"Start by calling bintra_triage_binary(file_path='{fp}'{extra_str}). "
                f"Report observed facts separately from heuristic indicators, include digital signature trust status, "
                f"and recommend concrete next tools if obfuscation or missing symbols are detected."
            )
        elif name == "root_cause_crash":
            dp = p_args.get("dmp_path")
            if not dp:
                raise ValueError("Prompt 'root_cause_crash' requires argument 'dmp_path'.")
            bp = p_args.get("binary_path", "")
            gp = p_args.get("ghidra_export_path", "")
            text = (
                f"Investigate the Windows crash dump at '{dp}'. "
                f"Run bintra_dmp_inspect and bintra_crash_rca on '{dp}', then fuse evidence with "
                f"bintra_fuse_evidence(dmp_path='{dp}', binary_path='{bp}', ghidra_export_path='{gp}'). "
                f"Distinguish confirmed faulting module/RVA facts from root-cause hypotheses."
            )
        elif name == "audit_windows_host":
            focus = p_args.get("focus", "all")
            text = (
                f"Run a read-only Windows host audit focused on '{focus}'. "
                f"Use bintra_windows_env_audit alongside relevant introspection tools "
                f"(bintra_driver_audit, bintra_service_audit, bintra_network_connections, bintra_registry_audit). "
                f"Flag any non-Windows degradation explicitly instead of guessing host state."
            )
        elif name == "diff_binary_versions":
            b_path = p_args.get("baseline_path")
            t_path = p_args.get("target_path")
            if not b_path or not t_path:
                raise ValueError("Prompt 'diff_binary_versions' requires 'baseline_path' and 'target_path'.")
            text = (
                f"Perform a semantic binary differential analysis between baseline '{b_path}' and target '{t_path}'. "
                f"Call bintra_binary_diff(baseline_path='{b_path}', target_path='{t_path}') and summarize added, "
                f"removed, and behaviorally modified routines."
            )
        elif name == "audit_neural_weights":
            tp = p_args.get("target_path")
            if not tp:
                raise ValueError("Prompt 'audit_neural_weights' requires argument 'target_path'.")
            text = (
                f"Audit the neural inference logic at '{tp}' without executing it. "
                f"If it is a PE binary, first call bintra_scan_hybrid(file_path='{tp}') to enumerate embedded AI "
                f"assets (ONNX, TFLite, DirectML, GGUF), then call bintra_wsp_audit(model_path='{tp}') when a "
                f"Safetensors-compatible tensor store is present. Report trojan/outlier-neuron indicators, "
                f"spectral effective rank, and whether selective column surgery (bintra_patch_weights) is "
                f"indicated. Separate measured facts from heuristic indicators."
            )
        else:
            raise ValueError(f"Unknown Bintra MCP prompt: '{name}'.")

        return self._decorate_result({
            "description": next((p["description"] for p in self.MCP_PROMPTS if p["name"] == name), ""),
            "messages": [
                {
                    "role": "user",
                    "content": {"type": "text", "text": text},
                }
            ],
        })

    @staticmethod
    def _apply_token_diet(tool_name: str, result_data: Any, args: Dict[str, Any]) -> Any:
        """Prune verbose boilerplate and bound large arrays when compact/summary_only is enabled."""
        if not isinstance(result_data, dict):
            return result_data
        compact = bool(args.get("compact")) or (os.environ.get("BINTRA_COMPACT_OUTPUT") == "1")
        summary_only = bool(args.get("summary_only"))
        max_items = args.get("max_list_items")
        if max_items is None and (compact or summary_only):
            max_items = 20

        if not (compact or summary_only or max_items is not None):
            return result_data

        data = dict(result_data)
        if tool_name == "bintra_inspect_binary" and (compact or summary_only):
            signature = data.get("security_authenticode")
            if isinstance(signature, dict) and not signature.get("error"):
                data["security_authenticode"] = {k: v for k, v in signature.items()
                                                 if k not in ("certificate_chain", "primary_signer", "notice")}
                data["_signature_view"] = "summary"
        elif tool_name == "bintra_sensory_audit" and (compact or summary_only):
            senses = data.get("senses")
            if isinstance(senses, dict):
                condensed = {}
                for s_name, s_val in senses.items():
                    if isinstance(s_val, dict):
                        condensed[s_name] = {
                            k: v for k, v in s_val.items()
                            if k not in ("name_ar", "name_en") and (
                                not summary_only or k in (
                                    "status", "present", "efficiency_score", "telemetry", "recommendation"
                                )
                            )
                        }
                    else:
                        condensed[s_name] = s_val
                data["senses"] = condensed
                data["_senses_view"] = "summary" if summary_only else "labels_omitted"

        elif tool_name == "bintra_triage_binary" and summary_only:
            from analysis_orchestrator import summarize_triage
            data = summarize_triage(data)

        elif tool_name == "bintra_ghidra_call_graph" and (compact or summary_only):
            if summary_only:
                data.pop("callees_map", None)
                data.pop("callers_map", None)
            elif isinstance(max_items, int) and max_items > 0:
                for map_key in ("callees_map", "callers_map"):
                    m = data.get(map_key)
                    if isinstance(m, dict) and len(m) > max_items:
                        keys = list(m.keys())[:max_items]
                        data[map_key] = {k: m[k] for k in keys}
                        data[f"_{map_key}_truncated"] = {"total": len(m), "shown": max_items}

        # Legacy compact/summary_only caps lists at 20, which silently
        # truncated the capabilities manifest to 20 of 51 tools while
        # total_tools still read 51 (only an underscored _tools_truncated
        # marker from prune_payload hinted at it). Capture the full tool
        # names before pruning so the truncation can be declared in
        # first-class fields. Non-compact calls return above untouched,
        # byte-identical to before.
        caps_tool_names: Optional[List[str]] = None
        if tool_name == "bintra_list_capabilities" and isinstance(data.get("tools"), list):
            caps_tool_names = [
                str(t.get("name")) for t in data["tools"] if isinstance(t, dict)
            ]

        if isinstance(max_items, int) and max_items > 0:
            data, _ = prune_payload(data, max_list_items=max_items)

        if caps_tool_names is not None and isinstance(data.get("tools"), list):
            returned = len(data["tools"])
            if returned < len(caps_tool_names):
                returned_names = {
                    str(t.get("name")) for t in data["tools"] if isinstance(t, dict)
                }
                omitted_names = [n for n in caps_tool_names if n not in returned_names]
                data["tools_total"] = len(caps_tool_names)
                data["tools_returned"] = returned
                data["tools_omitted"] = len(omitted_names)
                data["truncated"] = True
                data["omitted_tool_names"] = omitted_names
        return data

    @staticmethod
    def _structured_only_requested(params: Any) -> bool:
        """True when the client declares it consumes structuredContent.

        MCP hosts that only surface `content` text to the model need the
        full serialized JSON there (the historical default, kept for
        every client that does not opt in). A client that reads
        structuredContent declares the vendor capability
        experimental={"bintra/structuredContentOnly": true} in its
        per-request clientCapabilities and then receives a short summary
        in `content` instead of a second copy of the payload (measured
        2026-12-17: capabilities result 40,137 B on the wire, 19,064 B
        of it the duplicated content text). Hosts known to consume
        structuredContent can force it server-side with
        BINTRA_MCP_STRUCTURED_ONLY=1. structuredContent itself is never
        dropped: list_capabilities declares an outputSchema, which
        requires it, and machine consumers parse it.
        """
        if os.environ.get("BINTRA_MCP_STRUCTURED_ONLY") == "1":
            return True
        meta = params.get("_meta") if isinstance(params, dict) else None
        if not isinstance(meta, dict):
            return False
        caps = (meta.get("io.modelcontextprotocol/clientCapabilities")
                or meta.get("clientCapabilities"))
        exp = caps.get("experimental") if isinstance(caps, dict) else None
        return (isinstance(exp, dict)
                and exp.get("bintra/structuredContentOnly") is True)

    @staticmethod
    def _content_summary(tool_name: Any, data: Any, is_error: bool) -> str:
        """Short `content` text replacing the duplicated payload copy.

        Status/decision/error stay visible to content-only readers and
        to humans scanning logs; the full result is in structuredContent.
        """
        summary: Dict[str, Any] = {
            "tool": tool_name,
            "isError": is_error,
            "structuredContent": "full result in structuredContent",
        }
        if isinstance(data, dict):
            for key in ("status", "decision", "error", "execution", "coverage"):
                val = data.get(key)
                if val is not None:
                    summary[key] = str(val)[:500] if key == "error" else val
            # Report-contract shape wraps the producer result under "data";
            # surface its status/error so the summary stays truthful there too.
            inner = data.get("data")
            if isinstance(inner, dict):
                for key in ("status", "decision", "error"):
                    if key not in summary and inner.get(key) is not None:
                        val = inner[key]
                        summary[key] = str(val)[:500] if key == "error" else val
        return json.dumps(summary, separators=(",", ":"), ensure_ascii=False)

    def handle_tools_call(self, params: Dict[str, Any]) -> Dict[str, Any]:
        tool_name = params.get("name")
        args = params.get("arguments", {})
        if tool_name not in self.TOOL_SECURITY_METADATA and f"bintra_{tool_name}" in self.TOOL_SECURITY_METADATA:
            tool_name = f"bintra_{tool_name}"

        single = agent_transport.requested(params) and tool_name in self.report_tools
        try:
            from security import AuditLogger, ExecutionGuard, Capability, SecurityViolationError

            sec_meta = self.TOOL_SECURITY_METADATA.get(tool_name)
            if not sec_meta:
                raise SecurityViolationError(f"UNREGISTERED_TOOL: Tool '{tool_name}' has no registered security capability in PolicyEngine.")

            if args is None:
                args = {}
            self._validate_tool_arguments(tool_name, args)

            cap_val, mode, target_param = sec_meta
            cap = Capability(cap_val)

            dynamic_action = str(args.get("action", "")).strip().lower() if isinstance(args, dict) else ""
            is_reg_export = tool_name == "bintra_registry_audit" and dynamic_action == "export_reg"
            is_bridge_control = tool_name == "bintra_ghidra_live_bridge" and (dynamic_action or "status") != "status"
            is_triage_idempotent_write = (
                tool_name == "bintra_triage_binary"
                and isinstance(args, dict)
                and bool(str(args.get("idempotency_key") or "").strip())
                and not bool(args.get("dry_run", False))
            )
            is_mutating_or_exec = (
                mode not in ("READ", "QUERY")
                or is_reg_export
                or is_bridge_control
                or is_triage_idempotent_write
                or cap_val in (
                    "cap.workspace.write",
                    "cap.binary.patch",
                    "cap.ghidra.project_mutate",
                    "cap.ghidra.headless_exec",
                )
            )
            if AuditLogger.is_tamper_detected() and is_mutating_or_exec:
                reason = AuditLogger.get_tamper_reason() or self._audit_integrity_violation or "Audit log tamper detected"
                raise SecurityViolationError(
                    f"AUDIT_TAMPER_DETECTED: Refusing mutating/exec MCP tool '{tool_name}' while audit integrity is compromised ({reason})."
                )

            # Extract target path and derive workspace strictly server-side
            target_path = next((args.get(k) for k in TARGET_PATH_ARG_KEYS if args.get(k)), None)
            workspace_dir = self._resolve_server_workspace(args)
            if (tool_name == "bintra_ghidra_headless" and self._uses_default_root
                    and not args.get("workspace_dir") and not args.get("workspace")):
                # Host-selected default only. Never relocate a caller-specified root.
                from security.config import default_headless_workspace
                workspace_dir = default_headless_workspace()

            # Determine mediated target name
            effective_target = args.get(target_param) if target_param else (target_path or tool_name)
            if not effective_target:
                effective_target = tool_name

            req_metadata = {}
            if tool_name == "bintra_win_catalog_cmd":
                req_metadata["is_catalog_command"] = True

            with ExecutionGuard.scoped_session(target_binary_path=target_path, workspace_dir=workspace_dir):
                # COMPLETE MEDIATION: All MCP tool invocations MUST be authorized by Reference Monitor
                ExecutionGuard.request_access(
                    component="mcp_server",
                    operation=tool_name,
                    target=str(effective_target),
                    capability=cap,
                    access_mode=mode,
                    metadata=req_metadata
                )
                if is_reg_export:
                    reg_out = args.get("output_path") or args.get("reg_path")
                    if reg_out:
                        ExecutionGuard.request_access(
                            component="mcp_server",
                            operation="export_reg",
                            target=str(reg_out),
                            capability=Capability.WORKSPACE_WRITE,
                            access_mode="WRITE",
                        )
                raw_result_data = self.dispatch_tool(tool_name, args)
                return self._format_tool_result(
                    tool_name, args, raw_result_data, single=single,
                    structured_only=self._structured_only_requested(params))
        except Exception as exc:
            tb = traceback.format_exc()
            err_msg = f"Missing required parameter: {exc}" if isinstance(exc, KeyError) else str(exc)
            err_payload = {
                "status": "error",
                "tool": tool_name,
                "error": err_msg,
            }
            if isinstance(exc, OSError) and tool_name in (
                "bintra_dump_bytes", "bintra_inspect_binary", "bintra_process_resource_audit"
            ):
                from security.file_metadata import file_error
                err_payload.update(file_error(exc))
                if getattr(exc, "winerror", None) in (32, 33) and args.get("file_path"):
                    err_payload["readable"] = False
            if os.environ.get("BINTRA_DEBUG") == "1":
                err_payload["traceback"] = tb
            if tool_name in self.report_tools:
                contract.classify_exception(err_payload, exc)
                err_payload = contract.report(tool_name, err_payload)
            if single:
                err_text = None
            elif self._structured_only_requested(params):
                err_text = self._content_summary(tool_name, err_payload, True)
            else:
                err_text = contract.serialize(err_payload, os.getenv("BINTRA_PRETTY_PRINT") == "1")
            return self._decorate_result({
                "content": [] if single else [
                    {
                        "type": "text",
                        "text": err_text
                    }
                ],
                "structuredContent": err_payload,
                "isError": True
            })

    @staticmethod
    def _budget_binary(result, text, pretty):
        # Apply the budget to the payload, preserving the versioned envelope.
        budget = 4096
        if len(text.encode("utf-8")) <= budget or estimate_tokens(text) <= budget:
            return result, text
        envelope = result.get("schema_version") == "1.0" and "view" in result and "data" in result
        payload = result["data"] if envelope else result
        for limit in (16, 6, 2, 1, 0):
            if limit:
                shown, stats = prune_payload(payload, max_list_items=limit, max_str_len=512)
                shown["_output_budget"] = dict(estimated_tokens=budget, **stats)
            else:
                shown = {k: payload[k] for k in ("status", "format", "sha256", "file_size",
                         "opaque_predicates_detected", "identical_bytes", "changed_bytes",
                         "audit_degraded", "audit_tamper_detected") if k in payload}
                shown["_output_budget"] = dict(estimated_tokens=budget, details_omitted=True)
            if envelope:
                view = dict(result["view"], mode="compact")
                view["omissions"] = [*view["omissions"], {"path": "/data", "reason": "output_budget"}]
                candidate = dict(result, data=shown, view=view)
            else:
                candidate = shown
            serialized = contract.serialize(candidate, pretty)
            if estimate_tokens(serialized) <= budget:
                return candidate, serialized
        return candidate, serialized

    def _format_tool_result(self, tool_name, args, raw_result_data, *, single=False, structured_only=False):
        """Render a completed call without invoking the producer a second time."""
        from security import AuditLogger

        if tool_name in self.report_tools:
            raw_result_data = contract.object_data(raw_result_data)
        pretty_print = (os.environ.get("BINTRA_PRETTY_PRINT") == "1")
        baseline_pretty_str = contract.serialize(raw_result_data, pretty=True)
        baseline_tok = estimate_tokens(baseline_pretty_str)
        result_data = self._apply_token_diet(tool_name, raw_result_data, args if isinstance(args, dict) else {})
        if isinstance(result_data, dict) and AuditLogger.is_tamper_detected():
            result_data = dict(result_data)
            result_data["audit_degraded"] = True
            result_data["audit_tamper_detected"] = True
            result_data["audit_degraded_reason"] = AuditLogger.get_tamper_reason() or self._audit_integrity_violation
        if tool_name in self.report_tools:
            mode = "full"
            if args.get("summary_only"):
                mode = "summary"
            elif args.get("compact") or args.get("max_list_items") or os.getenv("BINTRA_COMPACT_OUTPUT") == "1":
                mode = "compact"
            result_data = contract.report(tool_name, raw_result_data, result_data, mode)
        # Capture the semantic result before reducing or encoding its fields.
        is_structured_error = signals_failure(result_data)
        serialized_text = contract.serialize(result_data, pretty_print)
        if (tool_name in {"bintra_deobfuscate_binary", "bintra_inspect_binary", "bintra_scan_hybrid",
                          "bintra_binary_diff", "bintra_sensory_audit", "bintra_triage_binary"}
                and isinstance(result_data, dict) and not is_structured_error):
            result_data, serialized_text = self._budget_binary(result_data, serialized_text, pretty_print)
        if os.environ.get("BINTRA_MODEL_IR") == "1" and isinstance(result_data, dict):
            from model_ir import envelope as _ir_envelope
            result_data = _ir_envelope(result_data)
            serialized_text = contract.serialize(result_data, pretty_print)
        call_stats = self.token_tracker.record_tool_call(
            tool_name=tool_name,
            args_text=json.dumps(args, separators=(",", ":"), ensure_ascii=False),
            output_text=serialized_text,
            baseline_output_tokens=baseline_tok,
        )
        if os.environ.get("BINTRA_TOKEN_TELEMETRY") == "1" and isinstance(result_data, dict):
            result_data = dict(result_data)
            result_data["_token_telemetry"] = {
                "call": call_stats,
                "session": self.token_tracker.summary(),
            }
            serialized_text = contract.serialize(result_data, pretty_print)
        # VM structured-only opt-in: content carries a short summary, the
        # full payload travels once in structuredContent. Agent-transport
        # `single` (empty content) takes precedence when both are requested.
        content_text = serialized_text
        if structured_only and isinstance(result_data, dict):
            content_text = self._content_summary(
                tool_name, result_data, is_structured_error)
        ret_obj = {
            "content": [] if single and isinstance(result_data, dict) else [
                {
                    "type": "text",
                    "text": content_text
                }
            ],
            "isError": is_structured_error
        }
        if isinstance(result_data, dict):
            ret_obj["structuredContent"] = result_data
        return self._decorate_result(ret_obj)

    def dispatch_tool(self, name: str, args: Dict[str, Any]) -> Any:
        if name not in self.TOOL_SECURITY_METADATA and f"bintra_{name}" in self.TOOL_SECURITY_METADATA:
            name = f"bintra_{name}"
        method_name = TOOL_HANDLERS.get(name)
        if method_name is None:
            raise ValueError(f"Unknown tool name: '{name}'")
        return getattr(self, method_name)(name, args)

    def _handle_single_request(self, msg: Any) -> Optional[Dict[str, Any]]:
        """Processes a single JSON-RPC 2.0 request or notification according to specification."""
        if not isinstance(msg, dict):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: message must be a JSON object"
                }
            }

        is_notification = ("id" not in msg)
        msg_id = msg.get("id")
        if msg.get("jsonrpc") != "2.0":
            if not is_notification:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32600,
                        "message": f"Invalid Request: missing or unsupported jsonrpc version {msg.get('jsonrpc')!r}"
                    }
                }
            return None

        method = msg.get("method")
        if not isinstance(method, str) or not method:
            if not is_notification:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32600,
                        "message": "Invalid Request: missing or invalid 'method'"
                    }
                }
            return None

        if "params" in msg:
            params = msg["params"]
            if not isinstance(params, dict):
                if not is_notification:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {
                            "code": -32602,
                            "message": f"Invalid params: expected JSON object, got {type(params).__name__}"
                        }
                    }
                return None
        else:
            params = {}

        strict_modern = (os.environ.get("BINTRA_MCP_STRICT_2026") == "1")
        has_meta = isinstance(params.get("_meta"), dict) or isinstance(msg.get("_meta"), dict)
        if strict_modern and method not in ("server/discover", "mcp/discover", "discovery") and not has_meta:
            if not is_notification:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32602,
                        "message": "Invalid params: '_meta' with protocolVersion and clientCapabilities is required in strict 2026-07-28 mode."
                    }
                }
            return None

        try:
            meta_ver = self._capture_client_meta(
                params,
                msg,
                strict_validate=True,
            )
        except ValueError as meta_err:
            if not is_notification:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32602,
                        "message": str(meta_err),
                    }
                }
            return None

        # Per MCP 2026-07-28 basic/index.mdx: modern requests MUST NOT use null request IDs.
        if not is_notification and msg_id is None and meta_ver == "2026-07-28":
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32600,
                    "message": "Invalid Request: MCP 2026-07-28 requests MUST use a string or integer id, not null."
                }
            }

        # Stateless MCP 2026-07-28: per-request protocolVersion check via _meta
        if meta_ver is not None and meta_ver not in SUPPORTED_PROTOCOL_VERSIONS:
            if not is_notification:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32022,
                        "message": f"Unsupported protocol version: '{meta_ver}'. Supported versions: {list(SUPPORTED_PROTOCOL_VERSIONS)}",
                        "data": {
                            "supported": list(SUPPORTED_PROTOCOL_VERSIONS),
                            "supportedVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                            "requested": meta_ver,
                            "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                            "latestProtocolVersion": LATEST_PROTOCOL_VERSION,
                        }
                    }
                }
            return None

        if method not in self.handlers:
            if not is_notification:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32601,
                        "message": f"Method not found: '{method}'"
                    }
                }
            return None

        try:
            handler = self.handlers[method]
            result = handler(params)
            if not is_notification:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": result
                }
        except ValueError as ve:
            if not is_notification:
                is_ver_err = "Unsupported protocol version" in str(ve)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32022 if is_ver_err else -32602,
                        "message": str(ve),
                        "data": {
                            "supported": list(SUPPORTED_PROTOCOL_VERSIONS),
                            "supportedVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                            "requested": params.get("io.modelcontextprotocol/protocolVersion") or params.get("protocolVersion") if isinstance(params, dict) else None,
                            "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
                            "latestProtocolVersion": LATEST_PROTOCOL_VERSION,
                        }
                    }
                }
            return None
        except Exception as ex:
            if not is_notification:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {
                        "code": -32603,
                        "message": f"Internal error: {ex}"
                    }
                }
        return None

    def run_stdio(self):
        """Standard JSON-RPC 2.0 loop reading from stdin and writing to stdout."""
        # Ensure utf-8 stdio. stdin MUST be reconfigured too: on Windows a piped
        # stdin defaults to the ANSI code page (e.g. cp1252), which silently
        # mangles non-ASCII file paths sent by MCP clients (JSON-RPC is UTF-8).
        # stdout uses newline="\n" so frames are not rewritten to CRLF.
        for stream_name, extra in (("stdin", {}), ("stdout", {"newline": "\n"}), ("stderr", {})):
            s = getattr(sys, stream_name, None)
            if s and hasattr(s, "reconfigure"):
                try:
                    s.reconfigure(encoding="utf-8", errors="replace", **extra)
                except Exception:
                    pass

        while True:
            try:
                line = sys.stdin.readline()
                if not line:
                    break
                line = line.strip()
                if not line:
                    continue

                msg = json.loads(line)
                if isinstance(msg, list):
                    if len(msg) == 0:
                        err_resp = {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {
                                "code": -32600,
                                "message": "Invalid Request: empty batch"
                            }
                        }
                        sys.stdout.write(contract.serialize(err_resp) + "\n")
                        sys.stdout.flush()
                    else:
                        batch_resps = []
                        for item in msg:
                            r = self._handle_single_request(item)
                            if r is not None:
                                batch_resps.append(r)
                        if batch_resps:
                            sys.stdout.write(contract.serialize(batch_resps) + "\n")
                            sys.stdout.flush()
                else:
                    r = self._handle_single_request(msg)
                    if r is not None:
                        sys.stdout.write(contract.serialize(r) + "\n")
                        sys.stdout.flush()

            except json.JSONDecodeError as jde:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32700,
                        "message": f"Parse error: {jde}"
                    }
                }
                sys.stdout.write(contract.serialize(err_resp) + "\n")
                sys.stdout.flush()
            except Exception as ex:
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32603,
                        "message": f"Internal error: {ex}"
                    }
                }
                sys.stdout.write(contract.serialize(err_resp) + "\n")
                sys.stdout.flush()


def main():
    server = BintraMcpServer()
    server.run_stdio()


if __name__ == "__main__":
    main()
