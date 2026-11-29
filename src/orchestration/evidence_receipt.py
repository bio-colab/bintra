# -*- coding: utf-8 -*-
"""
Bintra Orchestration Evidence Receipts, Payload Sanitizer & Monotonic Event Stream.
Complements EvidenceGraph and AuditLogger with compact, sanitized per-run receipts
and bounded incremental progress cursoring.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from itertools import count
from typing import Any, Dict, Iterable, List, Optional

from security import AuditLogger
from security.config import AUDIT_REDACTED_MARKER, AUDIT_SENSITIVE_PATTERNS

from .contracts import ExecutionEvidenceReceipt

_FORBIDDEN_EVENT_KEYS = frozenset({"instruction", "password", "secret", "token", "raw_bytes", "api_key"})
_MAX_STR_LEN = 256


def sanitize_evidence_payload(value: Any, *, max_str_len: int = _MAX_STR_LEN) -> Any:
    """
    Redacts credentials matching AUDIT_SENSITIVE_PATTERNS and bounds strings
    before attaching execution metadata to receipts or event streams.
    """
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        redacted = value
        for pat in AUDIT_SENSITIVE_PATTERNS:
            redacted = pat.sub(r"\1=" + AUDIT_REDACTED_MARKER, redacted)
        return redacted[:max_str_len]
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)[:64]
            if key_str.lower() in _FORBIDDEN_EVENT_KEYS:
                out[key_str] = AUDIT_REDACTED_MARKER
            else:
                out[key_str] = sanitize_evidence_payload(v, max_str_len=max_str_len)
        return out
    if isinstance(value, (list, tuple)):
        return [sanitize_evidence_payload(item, max_str_len=max_str_len) for item in list(value)[:64]]
    return str(value)[:max_str_len]


class ExecutionEventStream:
    """Thread-safe bounded ring buffer emitting sanitized orchestration progress events."""

    def __init__(self, max_events: int = 500) -> None:
        self._lock = threading.RLock()
        self._events: deque[Dict[str, Any]] = deque(maxlen=max(10, int(max_events)))
        self._sequence = count(1)

    def emit(
        self,
        event_type: str,
        *,
        execution_id: str,
        step_id: Optional[str] = None,
        **fields: Any,
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "sequence": next(self._sequence),
            "timestamp": round(time.time(), 3),
            "event": str(event_type)[:64],
            "execution_id": str(execution_id)[:64],
        }
        if step_id is not None:
            entry["step_id"] = str(step_id)[:128]
        for k, v in fields.items():
            k_str = str(k)[:64]
            if k_str.lower() in _FORBIDDEN_EVENT_KEYS:
                continue
            entry[k_str] = sanitize_evidence_payload(v)
        with self._lock:
            self._events.append(entry)
        return dict(entry)

    def latest_sequence(self) -> int:
        with self._lock:
            return int(self._events[-1]["sequence"]) if self._events else 0

    def get_events_since(
        self,
        sequence: int = 0,
        *,
        execution_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        seq_min = int(sequence)
        with self._lock:
            rows = [dict(ev) for ev in self._events if int(ev.get("sequence", 0)) > seq_min]
        if execution_id is not None:
            rows = [ev for ev in rows if ev.get("execution_id") == execution_id]
        return rows

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


GLOBAL_EXECUTION_EVENT_STREAM = ExecutionEventStream()


def build_execution_receipt(
    *,
    execution_id: str,
    attempt_id: str,
    fencing_token: int,
    operation: str,
    plan_hash: str,
    policy_fingerprint: str,
    target_sha256: Optional[str],
    status: str,
    idempotent_replay: bool,
    duration_ms: float,
    observed_fields: Iterable[str],
    stage_statuses: Dict[str, str],
    fallback_reason: Optional[str] = None,
    event_cursor_end: int = 0,
) -> ExecutionEvidenceReceipt:
    """Constructs a normalized, tamper-aware ExecutionEvidenceReceipt."""
    safe_reason = sanitize_evidence_payload(fallback_reason, max_str_len=64) if fallback_reason else None
    clean_statuses = {str(k)[:64]: str(v)[:32] for k, v in stage_statuses.items()}
    return ExecutionEvidenceReceipt(
        execution_id=str(execution_id)[:64],
        attempt_id=str(attempt_id)[:64],
        fencing_token=int(fencing_token),
        operation=str(operation)[:64],
        plan_hash=str(plan_hash)[:64],
        policy_fingerprint=str(policy_fingerprint)[:32],
        target_sha256=str(target_sha256).lower()[:64] if target_sha256 else None,
        status=str(status)[:32],
        idempotent_replay=bool(idempotent_replay),
        duration_ms=max(0.0, float(duration_ms)),
        observed_fields=tuple(str(f)[:64] for f in observed_fields),
        stage_statuses=clean_statuses,
        fallback_reason=str(safe_reason)[:64] if safe_reason else None,
        event_cursor_end=int(event_cursor_end),
        audit_tamper_detected=AuditLogger.is_tamper_detected(),
    )
