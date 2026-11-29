# -*- coding: utf-8 -*-
"""
Bintra Orchestration Resilience Primitives.
Provides typed failure classification (separating non-retryable security and
validation faults from transient I/O/RPC faults) and a thread-safe CircuitBreaker
to shield unstable external integrations such as live RPC bridges.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, Optional, Tuple, Type

from security import OutOfScopeError, SecurityViolationError, TargetMutationError


class FailureCategory(str, Enum):
    """Canonical error taxonomy governing retry and circuit-breaker policies."""

    SECURITY = "security"
    VALIDATION = "validation"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"
    TRANSIENT_IO = "transient_io"
    TIMEOUT = "timeout"
    INTERNAL = "internal"


@dataclass(frozen=True)
class FailureClassification:
    category: FailureCategory
    error_code: str
    recoverable: bool
    retry_delay_sec: float = 0.0
    message: str = ""


class FailureClassifier:
    """
    Classifies orchestration exceptions strictly fail-closed on security/scope/tamper
    violations so policy denials are never masked or retried.
    """

    @staticmethod
    def classify(exc: BaseException) -> FailureClassification:
        msg = str(exc or "")
        upper = msg.upper()

        if isinstance(exc, (TargetMutationError, OutOfScopeError, SecurityViolationError)):
            return FailureClassification(
                category=FailureCategory.SECURITY,
                error_code="SECURITY_VIOLATION",
                recoverable=False,
                message=msg[:256],
            )
        if "AUDIT_TAMPER_DETECTED" in upper:
            return FailureClassification(
                category=FailureCategory.SECURITY,
                error_code="AUDIT_TAMPER_DETECTED",
                recoverable=False,
                message=msg[:256],
            )
        if isinstance(exc, PermissionError):
            return FailureClassification(
                category=FailureCategory.SECURITY,
                error_code="PERMISSION_DENIED",
                recoverable=False,
                message=msg[:256],
            )
        if isinstance(exc, FileNotFoundError):
            return FailureClassification(
                category=FailureCategory.NOT_FOUND,
                error_code="FILE_NOT_FOUND",
                recoverable=False,
                message=msg[:256],
            )
        if isinstance(exc, (ValueError, TypeError, KeyError, IsADirectoryError)):
            return FailureClassification(
                category=FailureCategory.VALIDATION,
                error_code="VALIDATION_ERROR",
                recoverable=False,
                message=msg[:256],
            )
        if isinstance(exc, TimeoutError):
            return FailureClassification(
                category=FailureCategory.TIMEOUT,
                error_code="STEP_TIMEOUT",
                recoverable=True,
                retry_delay_sec=0.25,
                message=msg[:256],
            )
        if "IDEMPOTENCY_CONFLICT" in upper or "ACTIVE_LEASE_CONFLICT" in upper or "STALE_FENCING_TOKEN" in upper:
            return FailureClassification(
                category=FailureCategory.CONFLICT,
                error_code="EXECUTION_CONFLICT",
                recoverable=False,
                message=msg[:256],
            )
        if isinstance(exc, (OSError, ConnectionError)):
            return FailureClassification(
                category=FailureCategory.TRANSIENT_IO,
                error_code="TRANSIENT_IO_ERROR",
                recoverable=True,
                retry_delay_sec=0.15,
                message=msg[:256],
            )
        if isinstance(exc, RuntimeError) and any(tok in upper for tok in ("TIMED OUT", "UNAVAILABLE", "CONNECTION", "LOCKED", "BUSY")):
            return FailureClassification(
                category=FailureCategory.TRANSIENT_IO,
                error_code="TRANSIENT_RUNTIME_ERROR",
                recoverable=True,
                retry_delay_sec=0.15,
                message=msg[:256],
            )
        return FailureClassification(
            category=FailureCategory.INTERNAL,
            error_code=exc.__class__.__name__.upper(),
            recoverable=False,
            message=msg[:256],
        )


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass(frozen=True)
class CircuitBreakerConfig:
    failure_threshold: int = 3
    success_threshold: int = 2
    recovery_timeout_sec: float = 30.0
    window_size: int = 50
    excluded_exceptions: Tuple[Type[BaseException], ...] = field(
        default_factory=lambda: (SecurityViolationError, PermissionError, ValueError, KeyError)
    )


class CircuitBreakerOpenError(RuntimeError):
    """Raised when a CircuitBreaker refuses a call while OPEN."""

    def __init__(self, name: str, retry_after_sec: float) -> None:
        self.name = name
        self.retry_after_sec = max(0.0, float(retry_after_sec))
        super().__init__(
            f"CIRCUIT_BREAKER_OPEN: '{name}' is open after repeated failures; retry after {self.retry_after_sec:.1f}s."
        )


class CircuitBreaker:
    """Thread-safe three-state breaker (CLOSED -> OPEN -> HALF_OPEN -> CLOSED)."""

    def __init__(self, name: str, config: Optional[CircuitBreakerConfig] = None) -> None:
        self.name = name
        self.config = config or CircuitBreakerConfig()
        self._lock = threading.RLock()
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._success_count = 0
        self._opened_at: Optional[float] = None
        self._history: deque[Tuple[float, bool]] = deque(maxlen=max(1, int(self.config.window_size)))

    @property
    def state(self) -> CircuitState:
        with self._lock:
            if self._state == CircuitState.OPEN and self._opened_at is not None:
                if (time.monotonic() - self._opened_at) >= self.config.recovery_timeout_sec:
                    self._state = CircuitState.HALF_OPEN
                    self._success_count = 0
            return self._state

    def reset(self) -> None:
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failure_count = 0
            self._success_count = 0
            self._opened_at = None

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            st = self.state
            retry_after = 0.0
            if st == CircuitState.OPEN and self._opened_at is not None:
                retry_after = max(0.0, self.config.recovery_timeout_sec - (time.monotonic() - self._opened_at))
            return {
                "name": self.name,
                "state": st.value,
                "failure_count": self._failure_count,
                "success_count": self._success_count,
                "retry_after_sec": round(retry_after, 3),
                "recent_calls": len(self._history),
            }

    def call(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            st = self.state
            if st == CircuitState.OPEN:
                elapsed = time.monotonic() - (self._opened_at or 0.0)
                raise CircuitBreakerOpenError(self.name, self.config.recovery_timeout_sec - elapsed)

        try:
            result = fn(*args, **kwargs)
        except BaseException as exc:
            if not isinstance(exc, self.config.excluded_exceptions):
                self._record_failure()
            raise
        self._record_success()
        return result

    def _record_success(self) -> None:
        with self._lock:
            self._history.append((time.monotonic(), True))
            if self._state == CircuitState.HALF_OPEN:
                self._success_count += 1
                if self._success_count >= self.config.success_threshold:
                    self.reset()
            else:
                self._failure_count = 0

    def _record_failure(self) -> None:
        with self._lock:
            now = time.monotonic()
            self._history.append((now, False))
            if self._state == CircuitState.HALF_OPEN:
                self._state = CircuitState.OPEN
                self._opened_at = now
                self._success_count = 0
                return
            self._failure_count += 1
            if self._failure_count >= self.config.failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = now
