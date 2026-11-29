# -*- coding: utf-8 -*-
"""
Bintra Orchestration Contracts & Deterministic Digest Utilities.
Zero-dependency frozen dataclass definitions for DAG tasks, execution plans,
step checkpoints, and normalized evidence receipts.
"""

from __future__ import annotations

import hashlib
import json
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from security import Capability, PolicyEngine, TargetScope

DEFAULT_MAX_GRAPH_STEPS = 32


def canonical_json(value: Any) -> str:
    """Serializes arbitrary JSON-compatible structures into deterministic canonical JSON."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _cap_value(cap: Union[Capability, str]) -> str:
    return cap.value if isinstance(cap, Capability) else str(cap)


def resolve_capability(cap: Union[Capability, str]) -> Capability:
    """Resolves a Capability enum member from either a Capability instance, value, or name."""
    if isinstance(cap, Capability):
        return cap
    text = str(cap or "").strip()
    for member in Capability:
        if text == member.value or text == member.name:
            return member
    raise ValueError(f"Unknown capability identifier: {cap!r}")


@dataclass(frozen=True)
class TaskStep:
    """Single bounded node inside a Bintra execution DAG.

    Note: ``timeout_sec`` is enforced cooperatively for Python handlers via
    ``TaskOrchestrator.get_current_cancel_event()`` and bounded pool rotation;
    non-cooperative OS/C blocking calls cannot be forcibly preempted in-thread.
    """

    step_id: str
    operation: str
    handler_key: str
    depends_on: Tuple[str, ...] = ()
    required_capability: str = Capability.FILE_READ.value
    access_mode: str = "READ"
    timeout_sec: float = 60.0
    max_attempts: int = 1
    requires_confirmation: bool = False
    fallback_step_id: Optional[str] = None
    fallback_only: bool = False
    idempotent: bool = True
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        sid = str(self.step_id or "").strip()
        if not sid or len(sid) > 128:
            raise ValueError(f"Invalid step_id: {self.step_id!r}")
        object.__setattr__(self, "step_id", sid)
        op = str(self.operation or "").strip()
        if not op or len(op) > 128:
            raise ValueError(f"Invalid operation for step '{sid}': {self.operation!r}")
        object.__setattr__(self, "operation", op)
        hk = str(self.handler_key or op).strip()
        object.__setattr__(self, "handler_key", hk)
        mode = str(self.access_mode or "READ").strip().upper()
        if mode not in ("READ", "QUERY", "WRITE", "MODIFY", "DELETE", "EXECUTE"):
            raise ValueError(f"Invalid access_mode '{mode}' on step '{sid}'")
        object.__setattr__(self, "access_mode", mode)
        resolve_capability(self.required_capability)
        object.__setattr__(self, "required_capability", _cap_value(self.required_capability))
        deps = tuple(dict.fromkeys(str(d).strip() for d in self.depends_on if str(d).strip()))
        if sid in deps:
            raise ValueError(f"Step '{sid}' cannot depend on itself")
        object.__setattr__(self, "depends_on", deps)
        timeout_val = float(self.timeout_sec)
        if timeout_val <= 0 or timeout_val > 3600:
            raise ValueError(f"timeout_sec on step '{sid}' must be in (0, 3600]")
        object.__setattr__(self, "timeout_sec", timeout_val)
        attempts_val = int(self.max_attempts)
        if attempts_val < 1 or attempts_val > 10:
            raise ValueError(f"max_attempts on step '{sid}' must be in [1, 10]")
        object.__setattr__(self, "max_attempts", attempts_val)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_id": self.step_id,
            "operation": self.operation,
            "handler_key": self.handler_key,
            "depends_on": list(self.depends_on),
            "required_capability": self.required_capability,
            "access_mode": self.access_mode,
            "timeout_sec": self.timeout_sec,
            "max_attempts": self.max_attempts,
            "requires_confirmation": self.requires_confirmation,
            "fallback_step_id": self.fallback_step_id,
            "fallback_only": self.fallback_only,
            "idempotent": self.idempotent,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class TaskGraph:
    """Validated, bounded directed acyclic graph (DAG) of Bintra analysis steps."""

    goal: str
    steps: Tuple[TaskStep, ...]
    max_steps: int = DEFAULT_MAX_GRAPH_STEPS
    requires_confirmation: bool = False

    def __post_init__(self) -> None:
        clean_goal = str(self.goal or "").strip()[:1024]
        if not clean_goal:
            raise ValueError("TaskGraph goal must not be empty")
        object.__setattr__(self, "goal", clean_goal)

        step_tuple = tuple(self.steps)
        if not step_tuple:
            raise ValueError("TaskGraph must contain at least one TaskStep")
        if len(step_tuple) > int(self.max_steps):
            raise ValueError(f"TaskGraph exceeds max_steps ({len(step_tuple)} > {self.max_steps})")
        object.__setattr__(self, "steps", step_tuple)

        by_id: Dict[str, TaskStep] = {}
        for st in step_tuple:
            if st.step_id in by_id:
                raise ValueError(f"Duplicate step_id in TaskGraph: '{st.step_id}'")
            by_id[st.step_id] = st

        for st in step_tuple:
            for dep in st.depends_on:
                if dep not in by_id:
                    raise ValueError(f"Step '{st.step_id}' depends on missing step '{dep}'")
            if st.fallback_step_id and st.fallback_step_id not in by_id:
                raise ValueError(f"Step '{st.step_id}' references missing fallback '{st.fallback_step_id}'")

        # Acyclicity verification via topological Kahn traversal
        in_deg: Dict[str, int] = {st.step_id: len(st.depends_on) for st in step_tuple}
        children: Dict[str, List[str]] = {st.step_id: [] for st in step_tuple}
        for st in step_tuple:
            for dep in st.depends_on:
                children[dep].append(st.step_id)
        ready = deque([sid for sid, deg in in_deg.items() if deg == 0])
        visited = 0
        while ready:
            cur = ready.popleft()
            visited += 1
            for ch in children[cur]:
                in_deg[ch] -= 1
                if in_deg[ch] == 0:
                    ready.append(ch)
        if visited != len(step_tuple):
            raise ValueError("TaskGraph contains a dependency cycle")

        needs_conf = bool(self.requires_confirmation) or any(
            st.requires_confirmation or st.access_mode in ("WRITE", "MODIFY", "DELETE")
            for st in step_tuple
        )
        object.__setattr__(self, "requires_confirmation", needs_conf)

    def step_map(self) -> Dict[str, TaskStep]:
        return {st.step_id: st for st in self.steps}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "goal": self.goal,
            "max_steps": self.max_steps,
            "requires_confirmation": self.requires_confirmation,
            "steps": [st.to_dict() for st in self.steps],
        }


@dataclass(frozen=True)
class ExecutionPlan:
    """Validated, fingerprinted execution envelope produced before task execution."""

    plan_id: str
    operation: str
    graph: TaskGraph
    policy_fingerprint: str
    plan_hash: str
    requires_confirmation: bool
    predicted_capabilities: Tuple[str, ...]
    predicted_side_effects: Tuple[str, ...]
    allowed: bool
    denials: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "operation": self.operation,
            "plan_hash": self.plan_hash,
            "policy_fingerprint": self.policy_fingerprint,
            "requires_confirmation": self.requires_confirmation,
            "predicted_capabilities": list(self.predicted_capabilities),
            "predicted_side_effects": list(self.predicted_side_effects),
            "allowed": self.allowed,
            "denials": list(self.denials),
            "graph": self.graph.to_dict(),
        }


@dataclass(frozen=True)
class StepCheckpoint:
    """Persistent checkpoint representing the outcome of one DAG step."""

    step_id: str
    status: str
    step_hash: str
    attempt_count: int = 1
    duration_ms: float = 0.0
    error_code: Optional[str] = None
    error_category: Optional[str] = None
    output: Any = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step_id": self.step_id,
            "status": self.status,
            "step_hash": self.step_hash,
            "attempt_count": self.attempt_count,
            "duration_ms": round(float(self.duration_ms), 3),
            "error_code": self.error_code,
            "error_category": self.error_category,
            "output": self.output,
        }


@dataclass(frozen=True)
class ExecutionEvidenceReceipt:
    """Compact, normalized provenance receipt attached to orchestrated runs."""

    execution_id: str
    attempt_id: str
    fencing_token: int
    operation: str
    plan_hash: str
    policy_fingerprint: str
    target_sha256: Optional[str]
    status: str
    idempotent_replay: bool
    duration_ms: float
    observed_fields: Tuple[str, ...]
    stage_statuses: Dict[str, str]
    fallback_reason: Optional[str] = None
    event_cursor_end: int = 0
    audit_tamper_detected: bool = False
    schema_version: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "execution_id": self.execution_id,
            "attempt_id": self.attempt_id,
            "fencing_token": self.fencing_token,
            "operation": self.operation,
            "plan_hash": self.plan_hash,
            "policy_fingerprint": self.policy_fingerprint,
            "target_sha256": self.target_sha256,
            "status": self.status,
            "idempotent_replay": self.idempotent_replay,
            "duration_ms": round(max(0.0, float(self.duration_ms)), 3),
            "observed_fields": list(self.observed_fields),
            "stage_statuses": dict(self.stage_statuses),
            "fallback_reason": (str(self.fallback_reason)[:64] if self.fallback_reason else None),
            "event_cursor_end": int(self.event_cursor_end),
            "audit_tamper_detected": bool(self.audit_tamper_detected),
        }


def compute_plan_hash(graph: TaskGraph) -> str:
    """Returns a full SHA-256 hash of a normalized TaskGraph."""
    return hashlib.sha256(canonical_json(graph.to_dict()).encode("utf-8")).hexdigest()


def compute_step_hash(step: TaskStep, context_digest: str = "") -> str:
    """Returns a deterministic hash binding a step definition and its upstream inputs."""
    payload = {"step": step.to_dict(), "context_digest": context_digest}
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def compute_request_hash(
    *,
    operation: str,
    params: Dict[str, Any],
    target_sha256: Optional[str],
    policy_fingerprint: str,
) -> str:
    """
    Computes a strict idempotency request digest binding normalized parameters,
    immutable target binary digest, and active policy fingerprint.
    """
    payload = {
        "operation": str(operation),
        "params": params,
        "target_sha256": str(target_sha256 or "").lower(),
        "policy_fingerprint": str(policy_fingerprint),
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def compute_scope_digest(scope: Optional[TargetScope]) -> str:
    """Computes a stable owner/scope isolation digest for partitioning execution records."""
    if scope is None:
        return "global-default"
    ws = str(getattr(scope, "workspace_dir", ""))
    targets = sorted(str(p) for p in (getattr(scope, "_target_paths", set()) or set()))
    payload = {"workspace_dir": ws, "targets": targets}
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()[:24]


def compute_policy_fingerprint(scope: Optional[TargetScope] = None) -> str:
    """Delegates canonical policy fingerprinting to PolicyEngine."""
    return PolicyEngine.policy_fingerprint(scope)


def build_execution_plan(
    *,
    operation: str,
    graph: TaskGraph,
    scope: Optional[TargetScope] = None,
    target_resolver: Optional[Dict[str, str]] = None,
) -> ExecutionPlan:
    """
    Constructs a pre-execution ExecutionPlan by evaluating every TaskStep's
    capability and access mode read-only against PolicyEngine without executing steps.
    """
    from security import AccessRequest

    target_map = target_resolver or {}
    requests: List[AccessRequest] = []
    caps: List[str] = []
    for st in graph.steps:
        cap_enum = resolve_capability(st.required_capability)
        if cap_enum.value not in caps:
            caps.append(cap_enum.value)
        step_target = target_map.get(st.step_id) or str(st.metadata.get("target") or "")
        requests.append(
            AccessRequest(
                component=str(st.metadata.get("component") or "task_orchestrator"),
                operation=st.operation,
                target=step_target,
                requested_capability=cap_enum,
                access_mode=st.access_mode,
                metadata=dict(st.metadata),
            )
        )

    preview = PolicyEngine.preview_requests(requests, scope=scope)
    p_hash = compute_plan_hash(graph)
    plan_id = f"plan-{hashlib.sha256(f'{operation}|{p_hash}'.encode('utf-8')).hexdigest()[:16]}"
    return ExecutionPlan(
        plan_id=plan_id,
        operation=operation,
        graph=graph,
        policy_fingerprint=preview["policy_fingerprint"],
        plan_hash=p_hash,
        requires_confirmation=graph.requires_confirmation,
        predicted_capabilities=tuple(caps),
        predicted_side_effects=tuple(preview["side_effects"]),
        allowed=bool(preview["allowed"]),
        denials=tuple(preview["denials"]),
    )


def deduplicate_sequence(values: Iterable[str]) -> Tuple[str, ...]:
    """Preserves insertion order while deduplicating strings."""
    return tuple(dict.fromkeys(str(v) for v in values if v))
