# -*- coding: utf-8 -*-
"""
Bintra DAG Task Orchestrator.
Provides bounded topological execution across independent read-only stages and
dependent synthesis steps, with ExecutionGuard TargetScope propagation across worker
threads, fail-closed TOCTOU re-verification, fault classification, and step checkpointing.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from security import AuditLogger, ExecutionGuard, SecurityViolationError, TargetScope

from .contracts import (
    ExecutionEvidenceReceipt,
    ExecutionPlan,
    StepCheckpoint,
    TaskGraph,
    TaskStep,
    build_execution_plan,
    compute_request_hash,
    compute_scope_digest,
    compute_step_hash,
    resolve_capability,
)
from .evidence_receipt import (
    GLOBAL_EXECUTION_EVENT_STREAM,
    ExecutionEventStream,
    build_execution_receipt,
)
from .execution_store import ExecutionStateStore
from .resilience import CircuitBreaker, FailureCategory, FailureClassifier
from .runtime_probe import ResourceAdmissionGate

StepHandler = Callable[[TaskStep, Dict[str, Any]], Any]
_step_local = threading.local()


class ExecutionConfirmationRequiredError(RuntimeError):
    """Raised when a mutating or high-impact ExecutionPlan lacks explicit confirmation."""

    def __init__(self, plan: ExecutionPlan) -> None:
        self.plan = plan
        super().__init__(
            f"PLAN_CONFIRMATION_REQUIRED: Plan '{plan.plan_id}' ({plan.operation}) requires explicit confirmation."
        )


def _run_in_scope(scope: TargetScope, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Propagates the caller's TargetScope into worker threads safely."""
    prev = getattr(ExecutionGuard._thread_local, "scope", None)
    ExecutionGuard.set_current_scope(scope)
    try:
        return fn(*args, **kwargs)
    finally:
        ExecutionGuard._thread_local.scope = prev


class TaskOrchestrator:
    """Bounded, policy-governed DAG task orchestrator for Bintra.

    Step timeouts are enforced cooperatively via :meth:`get_current_cancel_event` /
    :meth:`is_current_step_cancelled` plus bounded worker-pool rotation capped by
    ``DEFAULT_MAX_ORPHAN_MULTIPLIER * pool_workers``.
    """

    DEFAULT_MAX_ORPHAN_MULTIPLIER: int = 2

    @staticmethod
    def get_current_cancel_event() -> Optional[threading.Event]:
        """Returns the cooperative cancellation Event for the currently executing DAG step, if any."""
        return getattr(_step_local, "cancel_event", None)

    @classmethod
    def is_current_step_cancelled(cls) -> bool:
        """True when the currently executing DAG step has exceeded its deadline and was cancelled."""
        ev = cls.get_current_cancel_event()
        return bool(ev is not None and ev.is_set())

    @classmethod
    def validate_plan(
        cls,
        *,
        operation: str,
        graph: TaskGraph,
        scope: Optional[TargetScope] = None,
        target_resolver: Optional[Dict[str, str]] = None,
    ) -> ExecutionPlan:
        """Evaluates a TaskGraph read-only and returns a fingerprinted ExecutionPlan."""
        active_scope = scope or ExecutionGuard.get_current_scope()
        return build_execution_plan(
            operation=operation,
            graph=graph,
            scope=active_scope,
            target_resolver=target_resolver,
        )

    @classmethod
    def execute_graph(
        cls,
        *,
        operation: str,
        graph: TaskGraph,
        handlers: Dict[str, StepHandler],
        request_params: Optional[Dict[str, Any]] = None,
        target_sha256: Optional[str] = None,
        target_resolver: Optional[Dict[str, str]] = None,
        store: Optional[ExecutionStateStore] = None,
        idempotency_key: Optional[str] = None,
        dry_run: bool = False,
        confirmation_granted: bool = False,
        max_workers: Optional[int] = None,
        worker_mode: str = "balanced",
        fail_fast: bool = False,
        lease_seconds: float = 300.0,
        breakers: Optional[Dict[str, CircuitBreaker]] = None,
        event_stream: Optional[ExecutionEventStream] = None,
        enforce_step_guard: bool = True,
    ) -> Dict[str, Any]:
        """
        Validates and executes a TaskGraph with optional idempotency replay,
        checkpoint resume, bounded thread parallelism, and structured evidence receipts.
        """
        started = time.perf_counter()
        scope = ExecutionGuard.get_current_scope()
        stream = event_stream or GLOBAL_EXECUTION_EVENT_STREAM
        execution_id = f"exec-{uuid.uuid4().hex[:16]}"
        target_map = dict(target_resolver or {})
        clean_key = str(idempotency_key or "").strip() or None
        attempt_id = execution_id
        fencing_token = 1
        active_store = store
        owned_store: Optional[ExecutionStateStore] = None

        plan = cls.validate_plan(
            operation=operation,
            graph=graph,
            scope=scope,
            target_resolver=target_map,
        )
        stream.emit(
            "plan_validated",
            execution_id=execution_id,
            operation=operation,
            plan_hash=plan.plan_hash,
            policy_fingerprint=plan.policy_fingerprint,
            allowed=plan.allowed,
            dry_run=dry_run,
        )

        if dry_run:
            return {
                "status": "validated",
                "dry_run": True,
                "execution_id": execution_id,
                "execution_plan": plan.to_dict(),
                "step_results": {},
                "step_checkpoints": {},
                "receipt": None,
            }

        if not plan.allowed:
            reason = plan.denials[0] if plan.denials else "PLAN_POLICY_DENIED"
            raise SecurityViolationError(reason)

        if plan.requires_confirmation and not confirmation_granted:
            raise ExecutionConfirmationRequiredError(plan)

        # Fail-closed tamper check whenever persistence or mutating steps are requested.
        if (clean_key is not None or store is not None) and AuditLogger.is_tamper_detected():
            tamper_reason = AuditLogger.get_tamper_reason() or "audit integrity compromised"
            raise SecurityViolationError(f"AUDIT_TAMPER_DETECTED: Refusing orchestrated run ({tamper_reason}).")

        if active_store is None and clean_key is not None:
            owned_store = ExecutionStateStore(scope=scope)
            active_store = owned_store

        try:
            prior_checkpoints: Dict[str, Dict[str, Any]] = {}
            scope_digest = compute_scope_digest(scope)

            if active_store is not None and clean_key is not None:
                req_hash = compute_request_hash(
                    operation=operation,
                    params=request_params or {},
                    target_sha256=target_sha256,
                    policy_fingerprint=plan.policy_fingerprint,
                )
                active_store.save_plan(
                    plan_id=plan.plan_id,
                    scope_digest=scope_digest,
                    plan_hash=plan.plan_hash,
                    operation=operation,
                    policy_fingerprint=plan.policy_fingerprint,
                    status="approved",
                    plan_payload=plan.to_dict(),
                )
                attempt, should_execute = active_store.acquire_attempt(
                    scope_digest=scope_digest,
                    operation=operation,
                    idempotency_key=clean_key,
                    request_hash=req_hash,
                    policy_fingerprint=plan.policy_fingerprint,
                    plan_id=plan.plan_id,
                    lease_seconds=lease_seconds,
                )
                attempt_id = str(attempt["attempt_id"])
                fencing_token = int(attempt["fencing_token"])

                if not should_execute:
                    cached = json.loads(attempt["result_json"]) if attempt.get("result_json") else {}
                    ev = stream.emit(
                        "execution_replayed",
                        execution_id=execution_id,
                        attempt_id=attempt_id,
                        fencing_token=fencing_token,
                        plan_hash=plan.plan_hash,
                    )
                    receipt = build_execution_receipt(
                        execution_id=execution_id,
                        attempt_id=attempt_id,
                        fencing_token=fencing_token,
                        operation=operation,
                        plan_hash=plan.plan_hash,
                        policy_fingerprint=plan.policy_fingerprint,
                        target_sha256=target_sha256,
                        status=str(cached.get("status", "ok")),
                        idempotent_replay=True,
                        duration_ms=(time.perf_counter() - started) * 1000.0,
                        observed_fields=list((cached.get("step_results") or {}).keys()),
                        stage_statuses=dict(cached.get("stage_statuses") or {}),
                        event_cursor_end=int(ev["sequence"]),
                    )
                    cached_out = dict(cached)
                    cached_out["execution_id"] = execution_id
                    cached_out["attempt_id"] = attempt_id
                    cached_out["fencing_token"] = fencing_token
                    cached_out["idempotent_replay"] = True
                    cached_out["receipt"] = receipt.to_dict()
                    return cached_out

                active_store.update_attempt_guarded(attempt_id, fencing_token, status="running")
                prior_checkpoints = active_store.get_completed_checkpoints(attempt_id)

            worker_budget = ResourceAdmissionGate.recommend_worker_budget(
                requested_workers=max_workers,
                mode=worker_mode,
            )
            pool_workers = worker_budget["max_workers"]

            checkpoints, step_results, stage_statuses, fallback_used = cls._execute_dag(
                execution_id=execution_id,
                attempt_id=attempt_id,
                fencing_token=fencing_token,
                graph=graph,
                handlers=handlers,
                target_map=target_map,
                scope=scope,
                pool_workers=pool_workers,
                fail_fast=fail_fast,
                breakers=breakers or {},
                stream=stream,
                active_store=active_store if clean_key is not None or store is not None else None,
                prior_checkpoints=prior_checkpoints,
                enforce_step_guard=enforce_step_guard,
                lease_seconds=lease_seconds,
            )

            failed_steps = [sid for sid, st in stage_statuses.items() if st == "failed"]
            completed_steps = [sid for sid, st in stage_statuses.items() if st == "ok"]
            if failed_steps and not completed_steps:
                overall_status = "failed"
            elif failed_steps:
                overall_status = "partial_success"
            else:
                overall_status = "ok"

            duration_ms = (time.perf_counter() - started) * 1000.0
            ev = stream.emit(
                "execution_completed" if overall_status != "failed" else "execution_failed",
                execution_id=execution_id,
                attempt_id=attempt_id,
                fencing_token=fencing_token,
                status=overall_status,
                duration_ms=round(duration_ms, 3),
            )
            receipt: ExecutionEvidenceReceipt = build_execution_receipt(
                execution_id=execution_id,
                attempt_id=attempt_id,
                fencing_token=fencing_token,
                operation=operation,
                plan_hash=plan.plan_hash,
                policy_fingerprint=plan.policy_fingerprint,
                target_sha256=target_sha256,
                status=overall_status,
                idempotent_replay=False,
                duration_ms=duration_ms,
                observed_fields=tuple(completed_steps),
                stage_statuses=stage_statuses,
                fallback_reason=fallback_used,
                event_cursor_end=int(ev["sequence"]),
            )
            payload = {
                "status": overall_status,
                "dry_run": False,
                "execution_id": execution_id,
                "attempt_id": attempt_id,
                "fencing_token": fencing_token,
                "idempotent_replay": False,
                "execution_plan": plan.to_dict(),
                "worker_budget": worker_budget,
                "stage_statuses": stage_statuses,
                "step_results": step_results,
                "step_checkpoints": {sid: cp.to_dict() for sid, cp in checkpoints.items()},
                "receipt": receipt.to_dict(),
            }

            if active_store is not None and clean_key is not None:
                final_attempt_state = "failed" if overall_status == "failed" else "completed"
                active_store.update_attempt_guarded(
                    attempt_id,
                    fencing_token,
                    status=final_attempt_state,
                    result=payload,
                    error_code="ORCHESTRATION_FAILED" if final_attempt_state == "failed" else None,
                )
            return payload

        except SecurityViolationError as sec_exc:
            stream.emit(
                "execution_blocked",
                execution_id=execution_id,
                attempt_id=attempt_id,
                error=str(sec_exc),
            )
            if active_store is not None and clean_key is not None:
                try:
                    active_store.update_attempt_guarded(
                        attempt_id,
                        fencing_token,
                        status="blocked",
                        error_code="SECURITY_VIOLATION",
                    )
                except Exception:
                    pass
            raise
        except Exception as exc:
            stream.emit(
                "execution_aborted",
                execution_id=execution_id,
                attempt_id=attempt_id,
                error=str(exc),
            )
            if active_store is not None and clean_key is not None:
                try:
                    active_store.update_attempt_guarded(
                        attempt_id,
                        fencing_token,
                        status="failed",
                        error_code=FailureClassifier.classify(exc).error_code,
                    )
                except Exception:
                    pass
            raise
        finally:
            if owned_store is not None:
                owned_store.close()

    @classmethod
    def _execute_dag(
        cls,
        *,
        execution_id: str,
        attempt_id: str,
        fencing_token: int,
        graph: TaskGraph,
        handlers: Dict[str, StepHandler],
        target_map: Dict[str, str],
        scope: TargetScope,
        pool_workers: int,
        fail_fast: bool,
        breakers: Dict[str, CircuitBreaker],
        stream: ExecutionEventStream,
        active_store: Optional[ExecutionStateStore],
        prior_checkpoints: Dict[str, Dict[str, Any]],
        enforce_step_guard: bool,
        lease_seconds: float = 300.0,
    ) -> Tuple[Dict[str, StepCheckpoint], Dict[str, Any], Dict[str, str], Optional[str]]:
        steps = graph.step_map()
        deferred_fallbacks: Set[str] = {sid for sid, st in steps.items() if st.fallback_only}
        pending: Set[str] = set(steps.keys()) - deferred_fallbacks
        checkpoints: Dict[str, StepCheckpoint] = {}
        step_results: Dict[str, Any] = {}
        stage_statuses: Dict[str, str] = {}
        fallback_used: Optional[str] = None
        had_timeout = False
        state_lock = threading.RLock()

        def _dep_context_digest(st: TaskStep) -> str:
            if not st.depends_on:
                return ""
            return "|".join(f"{d}:{checkpoints[d].step_hash}" for d in sorted(st.depends_on) if d in checkpoints)

        def _run_single_attempt(st: TaskStep, cancel_event: threading.Event) -> Tuple[Any, float]:
            prev_cancel = getattr(_step_local, "cancel_event", None)
            _step_local.cancel_event = cancel_event
            try:
                if enforce_step_guard:
                    step_target = target_map.get(st.step_id) or str(st.metadata.get("target") or "")
                    ExecutionGuard.request_access(
                        component=str(st.metadata.get("component") or "task_orchestrator"),
                        operation=st.operation,
                        target=step_target,
                        capability=resolve_capability(st.required_capability),
                        access_mode=st.access_mode,
                        metadata=dict(st.metadata),
                    )
                handler = handlers.get(st.handler_key)
                if handler is None:
                    raise KeyError(f"Missing handler for step '{st.step_id}' (handler_key='{st.handler_key}')")
                breaker = breakers.get(st.handler_key)
                dep_outputs = {d: step_results.get(d) for d in st.depends_on}
                out = breaker.call(handler, st, dep_outputs) if breaker is not None else handler(st, dep_outputs)
                return out, time.monotonic()
            finally:
                _step_local.cancel_event = prev_cancel

        def _record_step_done(st: TaskStep, cp: StepCheckpoint, out: Any) -> None:
            with state_lock:
                checkpoints[st.step_id] = cp
                step_results[st.step_id] = out
                stage_statuses[st.step_id] = cp.status
            stream.emit(
                "step_completed" if cp.status == "ok" else "step_failed",
                execution_id=execution_id,
                attempt_id=attempt_id,
                step_id=st.step_id,
                status=cp.status,
                attempts=cp.attempt_count,
                duration_ms=round(cp.duration_ms, 3),
                error_code=cp.error_code,
            )
            if active_store is not None:
                active_store.save_step_checkpoint(
                    attempt_id=attempt_id,
                    fencing_token=fencing_token,
                    step_id=st.step_id,
                    status="completed" if cp.status == "ok" else "failed",
                    step_hash=cp.step_hash,
                    attempt_count=cp.attempt_count,
                    duration_ms=cp.duration_ms,
                    error_code=cp.error_code,
                    output=out if cp.status == "ok" else None,
                )
                active_store.heartbeat_attempt(attempt_id, fencing_token, lease_seconds=lease_seconds)

        def _handle_step_failure(
            st: TaskStep,
            st_hash: str,
            exc: BaseException,
            attempt_num: int,
            step_start: float,
            in_flight: Dict[Future[Any], Tuple[TaskStep, str, int, float, float, threading.Event]],
            executor: ThreadPoolExecutor,
        ) -> Optional[str]:
            cls_info = FailureClassifier.classify(exc)
            if cls_info.category == FailureCategory.SECURITY:
                raise exc
            if cls_info.recoverable and attempt_num < st.max_attempts:
                if cls_info.retry_delay_sec > 0:
                    time.sleep(min(cls_info.retry_delay_sec, 1.0))
                now = time.monotonic()
                retry_cancel = threading.Event()
                fut_retry = executor.submit(_run_in_scope, scope, _run_single_attempt, st, retry_cancel)
                in_flight[fut_retry] = (st, st_hash, attempt_num + 1, step_start, now + st.timeout_sec, retry_cancel)
                return None
            if fail_fast:
                raise exc
            dur = (time.monotonic() - step_start) * 1000.0
            cp = StepCheckpoint(
                step_id=st.step_id,
                status="failed",
                step_hash=st_hash,
                attempt_count=attempt_num,
                duration_ms=dur,
                error_code=cls_info.error_code,
                error_category=cls_info.category.value,
                output={"error": cls_info.message, "error_code": cls_info.error_code},
            )
            _record_step_done(st, cp, cp.output)
            if st.fallback_step_id and st.fallback_step_id in deferred_fallbacks:
                deferred_fallbacks.remove(st.fallback_step_id)
                pending.add(st.fallback_step_id)
                return f"{st.step_id}->{st.fallback_step_id}"
            return st.fallback_step_id

        executor = ThreadPoolExecutor(max_workers=max(1, pool_workers))
        retired_executors: List[Tuple[ThreadPoolExecutor, List[Future[Any]]]] = []
        max_orphans = max(2, max(1, pool_workers) * cls.DEFAULT_MAX_ORPHAN_MULTIPLIER)
        in_flight: Dict[Future[Any], Tuple[TaskStep, str, int, float, float, threading.Event]] = {}
        try:
            while pending or in_flight:
                ready_now = [
                    steps[sid]
                    for sid in sorted(pending)
                    if all(dep in checkpoints for dep in steps[sid].depends_on)
                ]
                if not ready_now and not in_flight and pending:
                    for unreached in sorted(pending):
                        stage_statuses.setdefault(unreached, "skipped")
                    pending.clear()
                    break

                # Submit only up to available active slots so nothing queues behind an orphaned thread.
                for st in ready_now:
                    st_hash = compute_step_hash(st, _dep_context_digest(st))
                    prior = prior_checkpoints.get(st.step_id)
                    if prior and prior.get("step_hash") == st_hash and prior.get("status") == "completed":
                        pending.remove(st.step_id)
                        resumed_out = prior.get("output")
                        cp = StepCheckpoint(
                            step_id=st.step_id,
                            status="ok",
                            step_hash=st_hash,
                            attempt_count=int(prior.get("attempt_count", 1)),
                            duration_ms=float(prior.get("duration_ms", 0.0)),
                            output=resumed_out,
                        )
                        with state_lock:
                            checkpoints[st.step_id] = cp
                            step_results[st.step_id] = resumed_out
                            stage_statuses[st.step_id] = "ok"
                        stream.emit(
                            "step_resumed_from_checkpoint",
                            execution_id=execution_id,
                            attempt_id=attempt_id,
                            step_id=st.step_id,
                        )
                        continue

                    if len(in_flight) >= max(1, pool_workers):
                        break
                    pending.remove(st.step_id)
                    now = time.monotonic()
                    step_cancel = threading.Event()
                    fut = executor.submit(_run_in_scope, scope, _run_single_attempt, st, step_cancel)
                    in_flight[fut] = (st, st_hash, 1, now, now + st.timeout_sec, step_cancel)

                if in_flight:
                    now = time.monotonic()
                    min_rem = min(max(0.005, meta[4] - now) for meta in in_flight.values())
                    done, _ = wait(list(in_flight.keys()), timeout=min_rem, return_when=FIRST_COMPLETED)
                    for fut in done:
                        st, st_hash, attempt_num, step_start, deadline, cancel_ev = in_flight.pop(fut)
                        try:
                            out, finished_at = fut.result()
                            if finished_at > deadline:
                                had_timeout = True
                                cancel_ev.set()
                                raise TimeoutError(
                                    f"Step '{st.step_id}' completed at +{(finished_at - deadline):.4f}s "
                                    f"after deadline (timeout_sec={st.timeout_sec})"
                                )
                            dur = (finished_at - step_start) * 1000.0
                            cp = StepCheckpoint(
                                step_id=st.step_id,
                                status="ok",
                                step_hash=st_hash,
                                attempt_count=attempt_num,
                                duration_ms=dur,
                                output=out,
                            )
                            _record_step_done(st, cp, out)
                        except SecurityViolationError:
                            raise
                        except Exception as exc:
                            fb = _handle_step_failure(st, st_hash, exc, attempt_num, step_start, in_flight, executor)
                            if fb:
                                fallback_used = fb

                    now_after = time.monotonic()
                    expired = [f for f, meta in list(in_flight.items()) if now_after >= meta[4]]
                    if expired:
                        # Isolate wedged worker threads from downstream retries/fallbacks by rotating pool,
                        # after signalling cooperative cancellation and enforcing a strict orphan thread cap.
                        had_timeout = True
                        for fut in expired:
                            in_flight[fut][5].set()
                        still_retired: List[Tuple[ThreadPoolExecutor, List[Future[Any]]]] = []
                        for ret_ex, ret_futs in retired_executors:
                            if all(rf.done() for rf in ret_futs):
                                ret_ex.shutdown(wait=False, cancel_futures=True)
                            else:
                                still_retired.append((ret_ex, ret_futs))
                        retired_executors = still_retired
                        active_orphans = sum(
                            sum(1 for rf in ret_futs if not rf.done())
                            for _, ret_futs in retired_executors
                        )
                        if active_orphans + len(expired) > max_orphans:
                            for fut in expired:
                                in_flight.pop(fut, None)
                                fut.cancel()
                            stream.emit(
                                "orphan_worker_budget_exceeded",
                                execution_id=execution_id,
                                attempt_id=attempt_id,
                                active_orphans=active_orphans,
                                new_expired=len(expired),
                                max_orphans=max_orphans,
                            )
                            raise TimeoutError(
                                f"ORPHAN_WORKER_BUDGET_EXCEEDED: {active_orphans + len(expired)} hung step threads "
                                f"exceeded max_orphans={max_orphans}; failing closed."
                            )

                        retired_executors.append((executor, list(expired)))
                        executor = ThreadPoolExecutor(max_workers=max(1, pool_workers))
                        for fut in expired:
                            st, st_hash, attempt_num, step_start, _deadline, _ev = in_flight.pop(fut)
                            fut.cancel()
                            t_exc = TimeoutError(f"Step '{st.step_id}' exceeded timeout_sec={st.timeout_sec}")
                            fb = _handle_step_failure(st, st_hash, t_exc, attempt_num, step_start, in_flight, executor)
                            if fb:
                                fallback_used = fb
        finally:
            for ret_ex, _ in retired_executors:
                ret_ex.shutdown(wait=False, cancel_futures=True)
            executor.shutdown(wait=not had_timeout, cancel_futures=True)

        for skipped_fb in sorted(deferred_fallbacks):
            stage_statuses.setdefault(skipped_fb, "skipped")

        return checkpoints, step_results, stage_statuses, fallback_used
