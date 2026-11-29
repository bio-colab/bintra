# -*- coding: utf-8 -*-
"""
Bintra Orchestration Subsystem.
Provides replay-safe idempotent execution state tracking, policy-governed DAG
task orchestration, host runtime capability probing, circuit-breaker resilience,
and normalized execution evidence receipts.
"""

from .contracts import (
    ExecutionEvidenceReceipt,
    ExecutionPlan,
    StepCheckpoint,
    TaskGraph,
    TaskStep,
    build_execution_plan,
    compute_plan_hash,
    compute_policy_fingerprint,
    compute_request_hash,
    compute_scope_digest,
    compute_step_hash,
)
from .evidence_receipt import (
    GLOBAL_EXECUTION_EVENT_STREAM,
    ExecutionEventStream,
    build_execution_receipt,
    sanitize_evidence_payload,
)
from .execution_store import (
    ActiveExecutionLeaseError,
    ExecutionStateStore,
    IdempotencyConflictError,
    StaleAttemptFencingError,
)
from .resilience import (
    CircuitBreaker,
    CircuitBreakerConfig,
    CircuitBreakerOpenError,
    CircuitState,
    FailureCategory,
    FailureClassification,
    FailureClassifier,
)
from .runtime_probe import (
    HostResourceSnapshot,
    ResourceAdmissionGate,
    RuntimeCapabilityError,
    RuntimeCapabilityProbe,
)
from .task_runner import (
    ExecutionConfirmationRequiredError,
    TaskOrchestrator,
)

__all__ = [
    "ActiveExecutionLeaseError",
    "CircuitBreaker",
    "CircuitBreakerConfig",
    "CircuitBreakerOpenError",
    "CircuitState",
    "ExecutionConfirmationRequiredError",
    "ExecutionEventStream",
    "ExecutionEvidenceReceipt",
    "ExecutionPlan",
    "ExecutionStateStore",
    "FailureCategory",
    "FailureClassification",
    "FailureClassifier",
    "GLOBAL_EXECUTION_EVENT_STREAM",
    "HostResourceSnapshot",
    "IdempotencyConflictError",
    "ResourceAdmissionGate",
    "RuntimeCapabilityError",
    "RuntimeCapabilityProbe",
    "StaleAttemptFencingError",
    "StepCheckpoint",
    "TaskGraph",
    "TaskOrchestrator",
    "TaskStep",
    "build_execution_plan",
    "build_execution_receipt",
    "compute_plan_hash",
    "compute_policy_fingerprint",
    "compute_request_hash",
    "compute_scope_digest",
    "compute_step_hash",
    "sanitize_evidence_payload",
]
