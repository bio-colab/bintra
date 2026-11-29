# -*- coding: utf-8 -*-
"""
Bintra Idempotent Execution State Store.
Zero-dependency SQLite WAL state machine supporting atomic attempt claims,
monotonic fencing tokens, expiring execution leases, idempotency conflict
detection, and step-level checkpoint recovery confined strictly within TargetScope.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from typing import Any, Dict, Optional, Tuple

from security import AuditLogger, Capability, ExecutionGuard, PathIdentity, TargetScope

from .contracts import canonical_json

_DEFAULT_STORE_FILENAME = ".bintra_orchestration_state.sqlite3"
_DEFAULT_LEASE_SECONDS = 300.0

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS execution_plans (
    plan_id TEXT PRIMARY KEY,
    scope_digest TEXT NOT NULL,
    plan_hash TEXT NOT NULL,
    operation TEXT NOT NULL,
    policy_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_execution_plans_scope
    ON execution_plans (scope_digest, updated_at DESC);

CREATE TABLE IF NOT EXISTS execution_attempts (
    attempt_id TEXT PRIMARY KEY,
    plan_id TEXT,
    scope_digest TEXT NOT NULL,
    operation TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    policy_fingerprint TEXT NOT NULL,
    fencing_token INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('claimed', 'running', 'completed', 'failed', 'expired', 'canceled', 'blocked')),
    lease_expires_at REAL,
    last_heartbeat_at REAL,
    result_json TEXT,
    error_code TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE (scope_digest, operation, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_execution_attempts_lease
    ON execution_attempts (status, lease_expires_at);

CREATE TABLE IF NOT EXISTS execution_step_checkpoints (
    attempt_id TEXT NOT NULL,
    step_id TEXT NOT NULL,
    status TEXT NOT NULL,
    step_hash TEXT NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 1,
    duration_ms REAL NOT NULL DEFAULT 0.0,
    error_code TEXT,
    output_json TEXT,
    updated_at REAL NOT NULL,
    PRIMARY KEY (attempt_id, step_id)
);
"""


class IdempotencyConflictError(RuntimeError):
    """Raised when an idempotency key is reused with different parameters, target hash, or policy."""


class StaleAttemptFencingError(RuntimeError):
    """Raised when a stale worker tries to update an attempt with an outdated fencing token."""


class ActiveExecutionLeaseError(RuntimeError):
    """Raised when an active non-expired lease already owns the idempotency key."""


class ExecutionStateStore:
    """
    Persistent SQLite WAL (or `:memory:`) store for replay-safe orchestration attempts
    and resumable step checkpoints.
    """

    def __init__(self, db_path: Optional[str] = None, *, scope: Optional[TargetScope] = None) -> None:
        self._lock = threading.RLock()
        self._scope = scope or ExecutionGuard.get_current_scope()
        if db_path == ":memory:":
            self.db_path = ":memory:"
            self.in_memory = True
        else:
            raw_path = db_path or os.path.join(self._scope.workspace_dir, _DEFAULT_STORE_FILENAME)
            # Enforce workspace confinement and audit tamper gate via ExecutionGuard
            ExecutionGuard.request_access(
                component="task_orchestrator",
                operation="execution_store_open",
                target=raw_path,
                capability=Capability.WORKSPACE_WRITE,
                access_mode="WRITE",
            )
            can_path = PathIdentity.canonicalize(raw_path)
            parent = os.path.dirname(can_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            self.db_path = can_path
            self.in_memory = False
            if self._scope:
                self._scope.record_session_file(can_path)

        self._conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            # Configure busy_timeout FIRST so concurrent openers wait cleanly before WAL/schema PRAGMAs.
            self._conn.execute("PRAGMA busy_timeout=5000;")
            for attempt_idx in range(5):
                try:
                    if not self.in_memory:
                        self._conn.execute("PRAGMA journal_mode=WAL;")
                        self._conn.execute("PRAGMA synchronous=NORMAL;")
                    self._conn.executescript(_SCHEMA_SQL)
                    break
                except sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if attempt_idx < 4 and ("locked" in msg or "busy" in msg):
                        time.sleep(0.05 * (attempt_idx + 1))
                        continue
                    raise

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> "ExecutionStateStore":
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("ExecutionStateStore connection is already closed")
        return self._conn

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
        return {key: row[key] for key in row.keys()}

    def save_plan(
        self,
        *,
        plan_id: str,
        scope_digest: str,
        plan_hash: str,
        operation: str,
        policy_fingerprint: str,
        status: str,
        plan_payload: Dict[str, Any],
    ) -> None:
        now = time.time()
        with self._lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO execution_plans
                        (plan_id, scope_digest, plan_hash, operation, policy_fingerprint, status, plan_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(plan_id) DO UPDATE SET
                        status = excluded.status,
                        policy_fingerprint = excluded.policy_fingerprint,
                        plan_json = excluded.plan_json,
                        updated_at = excluded.updated_at
                    """,
                    (
                        plan_id,
                        scope_digest,
                        plan_hash,
                        operation,
                        policy_fingerprint,
                        status,
                        canonical_json(plan_payload),
                        now,
                        now,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    def acquire_attempt(
        self,
        *,
        scope_digest: str,
        operation: str,
        idempotency_key: str,
        request_hash: str,
        policy_fingerprint: str,
        plan_id: Optional[str] = None,
        lease_seconds: float = _DEFAULT_LEASE_SECONDS,
        now_ts: Optional[float] = None,
    ) -> Tuple[Dict[str, Any], bool]:
        """
        Atomically claims an idempotent execution slot or returns a verified replay.

        Returns `(attempt_dict, should_execute)`:
        - Completed attempt with matching request_hash + policy_fingerprint -> `(row, False)`
        - Matching key with differing request_hash or policy -> raises `IdempotencyConflictError`
        - New key, or expired/failed/canceled attempt -> claims/reclaims with bumped fencing_token -> `(row, True)`
        - Active unexpired lease -> raises `ActiveExecutionLeaseError`
        """
        if AuditLogger.is_tamper_detected():
            reason = AuditLogger.get_tamper_reason() or "audit integrity compromised"
            raise PermissionError(f"AUDIT_TAMPER_DETECTED: Refusing execution state lookup/replay ({reason}).")

        clean_key = str(idempotency_key or "").strip()
        if not clean_key or len(clean_key) > 255:
            raise ValueError("idempotency_key must be a non-empty string up to 255 characters")

        now = float(now_ts if now_ts is not None else time.time())
        lease_exp = now + max(1.0, float(lease_seconds))

        with self._lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute(
                    """
                    SELECT * FROM execution_attempts
                    WHERE scope_digest = ? AND operation = ? AND idempotency_key = ?
                    """,
                    (scope_digest, operation, clean_key),
                )
                row = cur.fetchone()
                if row is not None:
                    existing = self._row_to_dict(row)
                    if existing["request_hash"] != request_hash or existing["policy_fingerprint"] != policy_fingerprint:
                        raise IdempotencyConflictError(
                            "IDEMPOTENCY_CONFLICT: Reused idempotency_key with modified parameters, "
                            "target digest, or security policy."
                        )
                    if existing["status"] == "completed":
                        conn.execute("COMMIT;")
                        return existing, False
                    if existing["status"] in ("claimed", "running") and (existing.get("lease_expires_at") or 0.0) > now:
                        raise ActiveExecutionLeaseError(
                            f"ACTIVE_LEASE_CONFLICT: Attempt '{existing['attempt_id']}' currently holds an active lease."
                        )

                    next_token = int(existing["fencing_token"]) + 1
                    conn.execute(
                        """
                        UPDATE execution_attempts
                        SET fencing_token = ?, status = 'claimed', lease_expires_at = ?,
                            last_heartbeat_at = ?, plan_id = COALESCE(?, plan_id),
                            error_code = NULL, updated_at = ?
                        WHERE attempt_id = ? AND fencing_token = ?
                        """,
                        (next_token, lease_exp, now, plan_id, now, existing["attempt_id"], existing["fencing_token"]),
                    )
                    refreshed = conn.execute(
                        "SELECT * FROM execution_attempts WHERE attempt_id = ?",
                        (existing["attempt_id"],),
                    ).fetchone()
                    conn.execute("COMMIT;")
                    return self._row_to_dict(refreshed), True

                attempt_id = f"att-{uuid.uuid4().hex[:16]}"
                conn.execute(
                    """
                    INSERT INTO execution_attempts
                        (attempt_id, plan_id, scope_digest, operation, idempotency_key,
                         request_hash, policy_fingerprint, fencing_token, status,
                         lease_expires_at, last_heartbeat_at, result_json, error_code, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1, 'claimed', ?, ?, NULL, NULL, ?, ?)
                    """,
                    (attempt_id, plan_id, scope_digest, operation, clean_key, request_hash, policy_fingerprint, lease_exp, now, now, now),
                )
                created = conn.execute(
                    "SELECT * FROM execution_attempts WHERE attempt_id = ?",
                    (attempt_id,),
                ).fetchone()
                conn.execute("COMMIT;")
                return self._row_to_dict(created), True
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    def heartbeat_attempt(
        self,
        attempt_id: str,
        fencing_token: int,
        *,
        lease_seconds: float = _DEFAULT_LEASE_SECONDS,
        now_ts: Optional[float] = None,
    ) -> bool:
        """Refreshes the lease ONLY if the caller still owns the current fencing_token."""
        now = float(now_ts if now_ts is not None else time.time())
        lease_exp = now + max(1.0, float(lease_seconds))
        with self._lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute(
                    """
                    UPDATE execution_attempts
                    SET last_heartbeat_at = ?, lease_expires_at = ?, updated_at = ?
                    WHERE attempt_id = ? AND fencing_token = ? AND status IN ('claimed', 'running')
                    """,
                    (now, lease_exp, now, attempt_id, int(fencing_token)),
                )
                updated = cur.rowcount == 1
                conn.execute("COMMIT;")
                return updated
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    def update_attempt_guarded(
        self,
        attempt_id: str,
        fencing_token: int,
        *,
        status: str,
        result: Optional[Dict[str, Any]] = None,
        error_code: Optional[str] = None,
        now_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Updates attempt status/result iff `(attempt_id, fencing_token)` matches current lock owner."""
        now = float(now_ts if now_ts is not None else time.time())
        encoded_result = canonical_json(result) if result is not None else None
        with self._lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute(
                    """
                    UPDATE execution_attempts
                    SET status = ?, result_json = COALESCE(?, result_json),
                        error_code = ?, updated_at = ?
                    WHERE attempt_id = ? AND fencing_token = ?
                    """,
                    (status, encoded_result, error_code, now, attempt_id, int(fencing_token)),
                )
                if cur.rowcount != 1:
                    raise StaleAttemptFencingError(
                        f"STALE_FENCING_TOKEN: Attempt '{attempt_id}' rejected stale fencing_token={fencing_token}."
                    )
                row = conn.execute("SELECT * FROM execution_attempts WHERE attempt_id = ?", (attempt_id,)).fetchone()
                conn.execute("COMMIT;")
                return self._row_to_dict(row)
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    def save_step_checkpoint(
        self,
        *,
        attempt_id: str,
        fencing_token: int,
        step_id: str,
        status: str,
        step_hash: str,
        attempt_count: int = 1,
        duration_ms: float = 0.0,
        error_code: Optional[str] = None,
        output: Any = None,
    ) -> None:
        """Persists a step checkpoint after verifying the caller holds the active fencing token."""
        now = time.time()
        encoded = canonical_json(output) if output is not None else None
        with self._lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE;")
            try:
                owner = conn.execute(
                    "SELECT status FROM execution_attempts WHERE attempt_id = ? AND fencing_token = ?",
                    (attempt_id, int(fencing_token)),
                ).fetchone()
                if owner is None:
                    raise StaleAttemptFencingError(
                        f"STALE_FENCING_TOKEN: Cannot checkpoint step '{step_id}' with stale fencing_token={fencing_token}."
                    )
                conn.execute(
                    """
                    INSERT INTO execution_step_checkpoints
                        (attempt_id, step_id, status, step_hash, attempt_count, duration_ms, error_code, output_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(attempt_id, step_id) DO UPDATE SET
                        status = excluded.status,
                        step_hash = excluded.step_hash,
                        attempt_count = excluded.attempt_count,
                        duration_ms = excluded.duration_ms,
                        error_code = excluded.error_code,
                        output_json = excluded.output_json,
                        updated_at = excluded.updated_at
                    """,
                    (attempt_id, step_id, status, step_hash, int(attempt_count), float(duration_ms), error_code, encoded, now),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    def get_completed_checkpoints(self, attempt_id: str) -> Dict[str, Dict[str, Any]]:
        """Returns previously completed step checkpoints keyed by step_id for resume."""
        with self._lock:
            conn = self._require_conn()
            rows = conn.execute(
                "SELECT * FROM execution_step_checkpoints WHERE attempt_id = ? AND status = 'completed'",
                (attempt_id,),
            ).fetchall()
            out: Dict[str, Dict[str, Any]] = {}
            for r in rows:
                d = self._row_to_dict(r)
                d["output"] = json.loads(d["output_json"]) if d.get("output_json") else None
                out[d["step_id"]] = d
            return out

    def get_attempt(self, attempt_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = self._require_conn()
            row = conn.execute("SELECT * FROM execution_attempts WHERE attempt_id = ?", (attempt_id,)).fetchone()
            return self._row_to_dict(row) if row is not None else None
