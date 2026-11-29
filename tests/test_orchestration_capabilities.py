# -*- coding: utf-8 -*-
"""
Regression and integration tests for Bintra's clean-room orchestration subsystem:
- Idempotent Execution (SQLite WAL store, request_hash binding, lease + fencing tokens, checkpoint resume)
- Task Orchestration (bounded DAG parallelism, TargetScope thread propagation, FailureClassifier, CircuitBreaker)
- Policy-Based Execution (policy_fingerprint, dry-run validation, confirmation gate)
- Capability Registry & Runtime Probe (RuntimeCapabilityProbe, ResourceAdmissionGate, MCP discovery)
- Evidence Collection (ExecutionEvidenceReceipt, payload redaction, ExecutionEventStream cursors)
"""

import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from orchestration import (
    CircuitBreaker,
    CircuitBreakerConfig,
    CircuitBreakerOpenError,
    ExecutionConfirmationRequiredError,
    ExecutionEventStream,
    ExecutionStateStore,
    FailureCategory,
    FailureClassifier,
    HostResourceSnapshot,
    IdempotencyConflictError,
    ResourceAdmissionGate,
    RuntimeCapabilityError,
    RuntimeCapabilityProbe,
    StaleAttemptFencingError,
    TaskGraph,
    TaskOrchestrator,
    TaskStep,
    compute_policy_fingerprint,
    sanitize_evidence_payload,
)
from security import AuditLogger, Capability, ExecutionGuard, SecurityViolationError, TargetScope


def _build_minimal_pe(path: str, payload_byte: int = 0x90) -> str:
    """Writes a tiny syntactically valid PE32 binary for deterministic read-only tests."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x014C)  # IMAGE_FILE_MACHINE_I386
    struct.pack_into("<H", buf, 0x86, 1)
    struct.pack_into("<H", buf, 0x94, 0xE0)
    struct.pack_into("<H", buf, 0x96, 0x0102)
    struct.pack_into("<H", buf, 0x98, 0x010B)
    buf[0x190:0x195] = b".text"
    struct.pack_into("<I", buf, 0x198, 0x20)
    struct.pack_into("<I", buf, 0x19C, 0x1000)
    struct.pack_into("<I", buf, 0x1A0, 0x20)
    struct.pack_into("<I", buf, 0x1A4, 0x1C0)
    buf[0x1C0] = payload_byte
    with open(path, "wb") as fh:
        fh.write(buf)
    return path


class TestOrchestrationCapabilities(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_root = tempfile.mkdtemp(prefix="bintra_orch_test_")
        self.target_dir = os.path.join(self.tmp_root, "targets")
        self.ws_dir = os.path.join(self.tmp_root, "workspace")
        os.makedirs(self.target_dir, exist_ok=True)
        os.makedirs(self.ws_dir, exist_ok=True)
        self.pe_path = _build_minimal_pe(os.path.join(self.target_dir, "sample.exe"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_root, ignore_errors=True)

    def test_idempotent_replay_conflict_fencing_and_checkpoint_resume(self) -> None:
        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir):
            with ExecutionStateStore(":memory:") as store:
                attempts_log = {"s1": 0, "s2": 0}
                fail_s2_once = {"flag": True}

                graph = TaskGraph(
                    goal="Two-stage checkpoint resume graph",
                    steps=(
                        TaskStep(
                            step_id="s1",
                            operation="read_header",
                            handler_key="s1",
                            required_capability=Capability.FILE_READ.value,
                            metadata={"target": self.pe_path},
                        ),
                        TaskStep(
                            step_id="s2",
                            operation="parse_sections",
                            handler_key="s2",
                            depends_on=("s1",),
                            required_capability=Capability.FILE_READ.value,
                            metadata={"target": self.pe_path},
                        ),
                    ),
                )

                def _h_s1(_step, _deps):
                    attempts_log["s1"] += 1
                    return {"ok": True, "step": 1}

                def _h_s2(_step, deps):
                    attempts_log["s2"] += 1
                    if fail_s2_once["flag"]:
                        fail_s2_once["flag"] = False
                        raise RuntimeError("transient step failure")
                    return {"upstream": deps["s1"], "step": 2}

                handlers = {"s1": _h_s1, "s2": _h_s2}
                sha_initial = TargetScope.compute_sha256(self.pe_path)

                # First execution fails on s2 with fail_fast=True -> s1 checkpointed!
                with self.assertRaises(RuntimeError):
                    TaskOrchestrator.execute_graph(
                        operation="unit_pipeline",
                        graph=graph,
                        handlers=handlers,
                        request_params={"sample": 1},
                        target_sha256=sha_initial,
                        store=store,
                        idempotency_key="idem-resume-01",
                        fail_fast=True,
                        max_workers=1,
                    )
                self.assertEqual(attempts_log["s1"], 1)
                self.assertEqual(attempts_log["s2"], 1)

                # Resuming with same key bumps fencing_token to 2 and skips already completed s1!
                resumed = TaskOrchestrator.execute_graph(
                    operation="unit_pipeline",
                    graph=graph,
                    handlers=handlers,
                    request_params={"sample": 1},
                    target_sha256=sha_initial,
                    store=store,
                    idempotency_key="idem-resume-01",
                    fail_fast=True,
                    max_workers=1,
                )
                self.assertEqual(resumed["status"], "ok")
                self.assertFalse(resumed["idempotent_replay"])
                self.assertEqual(resumed["fencing_token"], 2)
                self.assertEqual(attempts_log["s1"], 1)
                self.assertEqual(attempts_log["s2"], 2)

                # Stale fencing_token=1 cannot overwrite completed attempt
                with self.assertRaises(StaleAttemptFencingError):
                    store.update_attempt_guarded(resumed["attempt_id"], 1, status="failed")

                # Replaying completed key returns cached result without executing either handler
                replay = TaskOrchestrator.execute_graph(
                    operation="unit_pipeline",
                    graph=graph,
                    handlers=handlers,
                    request_params={"sample": 1},
                    target_sha256=sha_initial,
                    store=store,
                    idempotency_key="idem-resume-01",
                    fail_fast=True,
                    max_workers=1,
                )
                self.assertTrue(replay["idempotent_replay"])
                self.assertTrue(replay["receipt"]["idempotent_replay"])
                self.assertEqual(attempts_log["s1"], 1)
                self.assertEqual(attempts_log["s2"], 2)

                # Same idempotency_key with changed target hash or params raises IdempotencyConflictError
                with self.assertRaises(IdempotencyConflictError):
                    TaskOrchestrator.execute_graph(
                        operation="unit_pipeline",
                        graph=graph,
                        handlers=handlers,
                        request_params={"sample": 1},
                        target_sha256="f" * 64,
                        store=store,
                        idempotency_key="idem-resume-01",
                    )

    def test_parallel_dag_propagates_target_scope_and_never_retries_security_denial(self) -> None:
        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir) as scope:
            observed_ws = []

            def _leaf(step, _deps):
                observed_ws.append(ExecutionGuard.get_current_scope().workspace_dir)
                return {"step": step.step_id}

            def _join(_step, deps):
                observed_ws.append(ExecutionGuard.get_current_scope().workspace_dir)
                return {"joined": sorted(deps.keys())}

            g = TaskGraph(
                goal="Parallel scope propagation",
                steps=(
                    TaskStep("a", "op_a", "leaf", metadata={"target": self.pe_path}),
                    TaskStep("b", "op_b", "leaf", metadata={"target": self.pe_path}),
                    TaskStep("c", "op_c", "join", depends_on=("a", "b"), metadata={"target": self.pe_path}),
                ),
            )
            res = TaskOrchestrator.execute_graph(
                operation="parallel_scope_test",
                graph=g,
                handlers={"leaf": _leaf, "join": _join},
                max_workers=2,
            )
            self.assertEqual(res["status"], "ok")
            self.assertEqual(len(observed_ws), 3)
            self.assertTrue(all(ws == scope.workspace_dir for ws in observed_ws))

            # Security denial must fail-closed on first attempt even if max_attempts=3
            sec_attempts = {"count": 0}

            def _sec_handler(_step, _deps):
                sec_attempts["count"] += 1
                ExecutionGuard.request_access(
                    component="safe_file_access",
                    operation="write_target",
                    target=self.pe_path,
                    capability=Capability.WORKSPACE_WRITE,
                    access_mode="WRITE",
                )

            g_sec = TaskGraph(
                goal="Security violation aborts immediately",
                steps=(
                    TaskStep(
                        "sec",
                        "read_target_step",
                        "sec",
                        max_attempts=3,
                        metadata={"target": self.pe_path},
                    ),
                ),
            )
            with self.assertRaises(SecurityViolationError):
                TaskOrchestrator.execute_graph(
                    operation="sec_abort",
                    graph=g_sec,
                    handlers={"sec": _sec_handler},
                    max_workers=1,
                )
            self.assertEqual(sec_attempts["count"], 1)

    def test_failure_classifier_and_transient_retry_behavior(self) -> None:
        self.assertFalse(FailureClassifier.classify(SecurityViolationError("DENY")).recoverable)
        self.assertEqual(FailureClassifier.classify(SecurityViolationError("DENY")).category, FailureCategory.SECURITY)
        self.assertTrue(FailureClassifier.classify(TimeoutError("rpc timed out")).recoverable)

        calls = {"n": 0}

        def _flaky(_step, _deps):
            calls["n"] += 1
            if calls["n"] < 2:
                raise OSError("temporary sharing lock")
            return {"recovered": True}

        g = TaskGraph(
            goal="Transient retry graph",
            steps=(TaskStep("r1", "read_step", "flaky", max_attempts=3),),
        )
        res = TaskOrchestrator.execute_graph(
            operation="retry_test",
            graph=g,
            handlers={"flaky": _flaky},
            enforce_step_guard=False,
        )
        self.assertEqual(res["status"], "ok")
        self.assertEqual(calls["n"], 2)
        self.assertEqual(res["step_checkpoints"]["r1"]["attempt_count"], 2)

    def test_policy_fingerprint_confirmation_gate_and_dry_run(self) -> None:
        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir) as s1:
            fp1 = compute_policy_fingerprint(s1)
        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir) as s2:
            fp2 = compute_policy_fingerprint(s2)
        self.assertEqual(fp1, fp2)

        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir):
            with mock.patch.dict(os.environ, {"BINTRA_PROVENANCE_HMAC_KEY": "secret-key"}):
                fp3 = compute_policy_fingerprint(ExecutionGuard.get_current_scope())
            self.assertNotEqual(fp1, fp3)

            ran = {"flag": False}

            def _mut(_step, _deps):
                ran["flag"] = True
                return {"written": True}

            out_file = os.path.join(self.ws_dir, "artifact.json")
            mut_graph = TaskGraph(
                goal="Guarded workspace write step",
                steps=(
                    TaskStep(
                        step_id="w1",
                        operation="write_artifact",
                        handler_key="w1",
                        required_capability=Capability.WORKSPACE_WRITE.value,
                        access_mode="WRITE",
                        requires_confirmation=True,
                        metadata={"target": out_file},
                    ),
                ),
            )
            dry = TaskOrchestrator.execute_graph(
                operation="write_op",
                graph=mut_graph,
                handlers={"w1": _mut},
                dry_run=True,
            )
            self.assertEqual(dry["status"], "validated")
            self.assertTrue(dry["dry_run"])
            self.assertFalse(ran["flag"])

            with self.assertRaises(ExecutionConfirmationRequiredError):
                TaskOrchestrator.execute_graph(
                    operation="write_op",
                    graph=mut_graph,
                    handlers={"w1": _mut},
                    confirmation_granted=False,
                )
            self.assertFalse(ran["flag"])

            done = TaskOrchestrator.execute_graph(
                operation="write_op",
                graph=mut_graph,
                handlers={"w1": _mut},
                confirmation_granted=True,
            )
            self.assertEqual(done["status"], "ok")
            self.assertTrue(ran["flag"])

    def test_circuit_breaker_and_ghidra_bridge_client_protection(self) -> None:
        from ghidra_live_bridge import GhidraLiveBridgeClient

        cb = CircuitBreaker("test-rpc", CircuitBreakerConfig(failure_threshold=2, recovery_timeout_sec=0.05))
        with self.assertRaises(ConnectionError):
            cb.call(lambda: (_ for _ in ()).throw(ConnectionError("down-1")))
        with self.assertRaises(ConnectionError):
            cb.call(lambda: (_ for _ in ()).throw(ConnectionError("down-2")))
        with self.assertRaises(CircuitBreakerOpenError):
            cb.call(lambda: "blocked")

        time.sleep(0.08)
        self.assertEqual(cb.call(lambda: "recovered"), "recovered")
        self.assertEqual(cb.call(lambda: "closed-again"), "closed-again")
        self.assertEqual(cb.snapshot()["state"], "closed")

        # Client breaker trips on transport URLError and opens cleanly
        url = "http://127.0.0.1:49991"
        GhidraLiveBridgeClient.reset_breaker(url)
        client = GhidraLiveBridgeClient(bridge_url=url, auth_token="tok")
        with mock.patch("urllib.request.urlopen", side_effect=OSError("refused")):
            for _ in range(3):
                with self.assertRaises(OSError):
                    client.ping()
            with self.assertRaises(CircuitBreakerOpenError):
                client.ping()
        GhidraLiveBridgeClient.reset_breaker(url)

    def test_runtime_probe_resource_admission_and_mcp_capability_integration(self) -> None:
        snap = HostResourceSnapshot("Windows", "AMD64", cpu_count=8, available_memory_mb=256, total_memory_mb=4096)
        low_mem = ResourceAdmissionGate.recommend_worker_budget(snapshot=snap, requested_workers=4, mode="latency")
        self.assertEqual(low_mem["max_workers"], 1)
        self.assertEqual(low_mem["reason"], "low_memory_headroom")

        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir):
            with open(self.pe_path, "rb") as fh:
                good_sha = hashlib.sha256(fh.read()).hexdigest()
            self.assertEqual(RuntimeCapabilityProbe.verify_tool_artifact(self.pe_path, good_sha), good_sha)
            with self.assertRaises(RuntimeCapabilityError):
                RuntimeCapabilityProbe.verify_tool_artifact(self.pe_path, "0" * 64)

        from mcp_server import BintraMcpServer

        srv = BintraMcpServer()
        caps_resp = srv.handle_tools_call(
            {"name": "bintra_list_capabilities", "arguments": {"include_runtime_probe": True}}
        )
        caps = json.loads(caps_resp["content"][0]["text"])
        self.assertEqual(caps["total_tools"], 51)
        self.assertIn("runtime_probe", caps)
        self.assertIn("policy_fingerprint", caps)
        self.assertIn("domains", caps["runtime_probe"])

        pb_resp = srv.handle_resources_read({"uri": "bintra://workflows/playbooks"})
        pb = json.loads(pb_resp["contents"][0]["text"])
        self.assertIn("playbook_plans", pb)
        self.assertIn("unified_binary_triage", pb["playbook_plans"])

    def test_triage_binary_orchestrator_replay_and_tamper_lockout(self) -> None:
        from analysis_orchestrator import BinaryTriageOrchestrator

        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir):
            dry = BinaryTriageOrchestrator.triage_binary(self.pe_path, dry_run=True)
            self.assertTrue(dry["dry_run"])
            self.assertEqual(dry["status"], "validated")
            self.assertIn("plan_hash", dry["execution_plan"])

            # Run real triage with workspace-persisted idempotency key
            res1 = BinaryTriageOrchestrator.triage_binary(
                self.pe_path,
                include_deobfuscation=False,
                include_sensory=False,
                idempotency_key="triage-e2e-1",
            )
            self.assertIn(res1["status"], ("ok", "partial_success"))
            self.assertFalse(res1["orchestration"]["idempotent_replay"])
            self.assertEqual(res1["execution_receipt"]["idempotent_replay"], False)

            # Verify cached replay bypasses PE deep inspector re-execution
            with mock.patch("pe_deep_forensics.PeDeepForensicsInspector.inspect", side_effect=AssertionError("should replay")):
                res2 = BinaryTriageOrchestrator.triage_binary(
                    self.pe_path,
                    include_deobfuscation=False,
                    include_sensory=False,
                    idempotency_key="triage-e2e-1",
                )
            self.assertTrue(res2["orchestration"]["idempotent_replay"])
            self.assertTrue(res2["execution_receipt"]["idempotent_replay"])
            self.assertEqual(res2["target_sha256"], res1["target_sha256"])

            # Mutating target binary invalidates idempotency key safely
            _build_minimal_pe(self.pe_path, payload_byte=0xCC)
            with self.assertRaises(IdempotencyConflictError):
                BinaryTriageOrchestrator.triage_binary(
                    self.pe_path,
                    include_deobfuscation=False,
                    include_sensory=False,
                    idempotency_key="triage-e2e-1",
                )

            # Tampered audit log blocks idempotent triage execution
            prev_tampered = AuditLogger._tamper_detected
            prev_reason = AuditLogger._tamper_reason
            try:
                AuditLogger.mark_tampered("unit test simulated tamper")
                with self.assertRaises(SecurityViolationError):
                    BinaryTriageOrchestrator.triage_binary(
                        self.pe_path,
                        include_deobfuscation=False,
                        include_sensory=False,
                        idempotency_key="triage-e2e-tamper",
                    )
            finally:
                AuditLogger._tamper_detected = prev_tampered
                AuditLogger._tamper_reason = prev_reason

    def test_evidence_redaction_and_monotonic_event_stream(self) -> None:
        sanitized = sanitize_evidence_payload({"cmd": "bintra --token=secret123", "secret": "abc"})
        self.assertNotIn("secret123", sanitized["cmd"])
        self.assertNotIn("abc", sanitized["secret"])

        stream = ExecutionEventStream(max_events=20)
        e1 = stream.emit("step_started", execution_id="exec-a", step_id="s1", password="hidden")
        e2 = stream.emit("step_completed", execution_id="exec-a", step_id="s1")
        self.assertNotIn("password", e1)
        self.assertEqual(len(stream.get_events_since(e1["sequence"] - 1)), 2)
        self.assertEqual(stream.get_events_since(e1["sequence"]), [e2])

    def test_cli_triage_dry_run_and_idempotency_key_end_to_end(self) -> None:
        import subprocess

        cli_script = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src", "cli.py"))
        env = dict(os.environ)
        env["BINTRA_WORKSPACE_DIR"] = self.ws_dir

        dry_proc = subprocess.run(
            [sys.executable, cli_script, "triage", self.pe_path, "--dry-run", "--workspace", self.ws_dir],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(dry_proc.returncode, 0, msg=dry_proc.stderr)
        dry_json = json.loads(dry_proc.stdout)
        self.assertEqual(dry_json["status"], "validated")
        self.assertTrue(dry_json["dry_run"])

        out1 = subprocess.run(
            [
                sys.executable,
                cli_script,
                "triage",
                self.pe_path,
                "--skip-deobf",
                "--skip-sensory",
                "--idempotency-key",
                "cli-idem-e2e-1",
                "--workers",
                "2",
                "--workspace",
                self.ws_dir,
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(out1.returncode, 0, msg=out1.stderr)
        j1 = json.loads(out1.stdout)
        self.assertFalse(j1["orchestration"]["idempotent_replay"])

        out2 = subprocess.run(
            [
                sys.executable,
                cli_script,
                "triage",
                self.pe_path,
                "--skip-deobf",
                "--skip-sensory",
                "--idempotency-key",
                "cli-idem-e2e-1",
                "--workers",
                "2",
                "--workspace",
                self.ws_dir,
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        self.assertEqual(out2.returncode, 0, msg=out2.stderr)
        j2 = json.loads(out2.stdout)
        self.assertTrue(j2["orchestration"]["idempotent_replay"])
        self.assertTrue(j2["execution_receipt"]["idempotent_replay"])

        bad_w = subprocess.run(
            [sys.executable, cli_script, "triage", self.pe_path, "--workers", "0", "--workspace", self.ws_dir],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertNotEqual(bad_w.returncode, 0)

    def test_step_timeout_enforcement_and_fallback_step_activation(self) -> None:
        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir):
            t0 = time.perf_counter()
            timeout_graph = TaskGraph(
                goal="Timeout and fallback activation",
                steps=(
                    TaskStep(
                        step_id="slow_primary",
                        operation="read_primary",
                        handler_key="slow",
                        timeout_sec=0.06,
                        max_attempts=1,
                        fallback_step_id="fast_fallback",
                        metadata={"target": self.pe_path},
                    ),
                    TaskStep(
                        step_id="fast_fallback",
                        operation="read_fallback",
                        handler_key="fallback",
                        fallback_only=True,
                        metadata={"target": self.pe_path},
                    ),
                ),
            )

            def _slow(_step, _deps):
                time.sleep(1.2)
                return {"unexpected": True}

            def _fallback(_step, _deps):
                return {"recovered_via": "fast_fallback"}

            res = TaskOrchestrator.execute_graph(
                operation="timeout_fb_test",
                graph=timeout_graph,
                handlers={"slow": _slow, "fallback": _fallback},
                fail_fast=False,
                max_workers=1,
            )
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 0.9)
            self.assertEqual(res["stage_statuses"]["slow_primary"], "failed")
            self.assertEqual(res["step_checkpoints"]["slow_primary"]["error_code"], "STEP_TIMEOUT")
            self.assertEqual(res["stage_statuses"]["fast_fallback"], "ok")
            self.assertEqual(res["receipt"]["fallback_reason"], "slow_primary->fast_fallback")

            # When primary succeeds, fallback_only step must remain skipped
            ok_graph = TaskGraph(
                goal="Primary passes, fallback skipped",
                steps=(
                    TaskStep(
                        step_id="ok_primary",
                        operation="read_primary",
                        handler_key="ok",
                        fallback_step_id="unused_fallback",
                        metadata={"target": self.pe_path},
                    ),
                    TaskStep(
                        step_id="unused_fallback",
                        operation="read_fallback",
                        handler_key="fallback",
                        fallback_only=True,
                        metadata={"target": self.pe_path},
                    ),
                ),
            )
            res_ok = TaskOrchestrator.execute_graph(
                operation="skip_fb_test",
                graph=ok_graph,
                handlers={"ok": lambda _s, _d: {"done": True}, "fallback": _fallback},
            )
            self.assertEqual(res_ok["stage_statuses"]["ok_primary"], "ok")
            self.assertEqual(res_ok["stage_statuses"]["unused_fallback"], "skipped")
            self.assertIsNone(res_ok["receipt"]["fallback_reason"])

    def test_worker_budget_validation_and_mcp_summary_only_diet(self) -> None:
        with self.assertRaises(ValueError):
            ResourceAdmissionGate.recommend_worker_budget(requested_workers=0)
        with self.assertRaises(ValueError):
            ResourceAdmissionGate.recommend_worker_budget(requested_workers=-2)

        probe = RuntimeCapabilityProbe.probe_all()
        self.assertIn("ghidra_live_bridge", probe["domains"])

        from mcp_server import BintraMcpServer

        srv = BintraMcpServer()
        resp = srv.handle_tools_call(
            {
                "name": "bintra_triage_binary",
                "arguments": {
                    "file_path": self.pe_path,
                    "include_deobfuscation": False,
                    "include_sensory": False,
                    "summary_only": True,
                },
            }
        )
        payload = json.loads(resp["content"][0]["text"])
        self.assertIn("execution_receipt", payload)
        self.assertIn("orchestration", payload)
        self.assertTrue(payload["evidence_graph"].get("summary_omitted"))

    @unittest.skipUnless(
        sys.platform == "win32" and os.path.isfile(r"C:\Windows\System32\SnippingTool.exe"),
        "Requires Windows SnippingTool.exe",
    )
    def test_live_snipping_tool_binary_orchestration_and_zero_mutation(self) -> None:
        from analysis_orchestrator import BinaryTriageOrchestrator

        snip_exe = r"C:\Windows\System32\SnippingTool.exe"
        pre_sha = TargetScope.compute_sha256(snip_exe)
        with ExecutionGuard.scoped_session(target_binary_path=snip_exe, workspace_dir=self.ws_dir):
            self.assertEqual(RuntimeCapabilityProbe.verify_tool_artifact(snip_exe, pre_sha), pre_sha)
            res1 = BinaryTriageOrchestrator.triage_binary(
                snip_exe,
                idempotency_key="win-snipping-tool-1",
                max_workers=4,
            )
            self.assertEqual(res1["status"], "ok")
            self.assertEqual(res1["target_sha256"], pre_sha)
            self.assertFalse(res1["orchestration"]["idempotent_replay"])

            res2 = BinaryTriageOrchestrator.triage_binary(
                snip_exe,
                idempotency_key="win-snipping-tool-1",
                max_workers=4,
            )
            self.assertTrue(res2["orchestration"]["idempotent_replay"])
            self.assertTrue(res2["execution_receipt"]["idempotent_replay"])
        self.assertEqual(TargetScope.compute_sha256(snip_exe), pre_sha)

    def test_policy_fingerprint_tracks_capability_and_mcp_policy_mutations(self) -> None:
        from security.capability_registry import CapabilityRegistry
        import bintra_mcp.config as mcp_cfg

        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir) as scope:
            base_fp = compute_policy_fingerprint(scope)

            # Mutating component capabilities must shift policy_fingerprint
            orig_caps = set(CapabilityRegistry.COMPONENT_CAPABILITIES.get("dummy_component_fp_test", set()))
            try:
                CapabilityRegistry.COMPONENT_CAPABILITIES["dummy_component_fp_test"] = {Capability.FILE_READ}
                cap_mut_fp = compute_policy_fingerprint(scope)
                self.assertNotEqual(base_fp, cap_mut_fp)
            finally:
                if orig_caps:
                    CapabilityRegistry.COMPONENT_CAPABILITIES["dummy_component_fp_test"] = orig_caps
                else:
                    CapabilityRegistry.COMPONENT_CAPABILITIES.pop("dummy_component_fp_test", None)
            self.assertEqual(compute_policy_fingerprint(scope), base_fp)

            # Mutating MCP tool side-effect/metadata table must also shift policy_fingerprint
            with mock.patch.object(
                mcp_cfg,
                "SIDE_EFFECT_CAPABLE_TOOLS",
                mcp_cfg.SIDE_EFFECT_CAPABLE_TOOLS | {"bintra_inspect_binary"},
            ):
                mcp_mut_fp = compute_policy_fingerprint(scope)
                self.assertNotEqual(base_fp, mcp_mut_fp)

    def test_dag_strict_deadline_cooperative_cancel_and_orphan_worker_budget(self) -> None:
        import threading
        import time

        with ExecutionGuard.scoped_session(target_binary_path=self.pe_path, workspace_dir=self.ws_dir):
            # 1. Cooperative cancellation wakes worker when timeout_sec expires, and fallback runs
            cancel_observed = threading.Event()

            def _coop_hang(_step, _deps):
                ev = TaskOrchestrator.get_current_cancel_event()
                if ev is not None and ev.wait(timeout=2.0):
                    cancel_observed.set()
                return {"unexpected": True}

            def _fb_ok(_step, _deps):
                return {"recovered": True}

            g_coop = TaskGraph(
                goal="Cooperative cancel and fallback test",
                steps=(
                    TaskStep(
                        step_id="slow",
                        operation="slow_op",
                        handler_key="slow",
                        timeout_sec=0.05,
                        fallback_step_id="fb",
                        metadata={"target": self.pe_path},
                    ),
                    TaskStep(
                        step_id="fb",
                        operation="fb_op",
                        handler_key="fb",
                        fallback_only=True,
                        metadata={"target": self.pe_path},
                    ),
                ),
            )
            res = TaskOrchestrator.execute_graph(
                operation="coop_cancel_test",
                graph=g_coop,
                handlers={"slow": _coop_hang, "fb": _fb_ok},
                max_workers=1,
            )
            self.assertTrue(cancel_observed.wait(timeout=1.0))
            self.assertEqual(res["stage_statuses"]["slow"], "failed")
            self.assertEqual(res["stage_statuses"]["fb"], "ok")
            self.assertEqual(res["step_checkpoints"]["slow"]["error_code"], "STEP_TIMEOUT")

            # 2. Unbounded orphan rotation fails closed when active wedged threads exceed cap
            release_wedged = threading.Event()
            try:
                def _wedged(_step, _deps):
                    release_wedged.wait(timeout=5.0)
                    return {"done": True}

                g_wedge = TaskGraph(
                    goal="Orphan worker cap enforcement",
                    steps=(
                        TaskStep(
                            step_id="w1",
                            operation="w1",
                            handler_key="w",
                            timeout_sec=0.03,
                            metadata={"target": self.pe_path},
                        ),
                        TaskStep(
                            step_id="w2",
                            operation="w2",
                            handler_key="w",
                            depends_on=("w1",),
                            timeout_sec=0.03,
                            metadata={"target": self.pe_path},
                        ),
                        TaskStep(
                            step_id="w3",
                            operation="w3",
                            handler_key="w",
                            depends_on=("w2",),
                            timeout_sec=0.03,
                            metadata={"target": self.pe_path},
                        ),
                    ),
                )
                with self.assertRaises(TimeoutError) as ctx:
                    TaskOrchestrator.execute_graph(
                        operation="orphan_cap_test",
                        graph=g_wedge,
                        handlers={"w": _wedged},
                        max_workers=1,
                    )
                self.assertIn("ORPHAN_WORKER_BUDGET_EXCEEDED", str(ctx.exception))
            finally:
                release_wedged.set()

            # 3. Future returning in `done` AFTER deadline MUST be rejected as STEP_TIMEOUT
            import orchestration.task_runner as tr_mod
            real_wait = tr_mod.wait

            def _wait_after_overshoot(fs, timeout=None, return_when=None):
                real_wait(fs, timeout=0.2, return_when=return_when)
                return real_wait(fs, timeout=0.05, return_when=return_when)

            def _late_finish(_step, _deps):
                time.sleep(0.06)
                return {"too_late": True}

            g_late = TaskGraph(
                goal="Reject done future that finished past deadline",
                steps=(
                    TaskStep(
                        step_id="late",
                        operation="late_op",
                        handler_key="late",
                        timeout_sec=0.02,
                        fallback_step_id="fb2",
                        metadata={"target": self.pe_path},
                    ),
                    TaskStep(
                        step_id="fb2",
                        operation="fb2_op",
                        handler_key="fb2",
                        fallback_only=True,
                        metadata={"target": self.pe_path},
                    ),
                ),
            )
            with mock.patch("orchestration.task_runner.wait", side_effect=_wait_after_overshoot):
                res_late = TaskOrchestrator.execute_graph(
                    operation="done_overshoot_test",
                    graph=g_late,
                    handlers={"late": _late_finish, "fb2": _fb_ok},
                    max_workers=1,
                )
            self.assertEqual(res_late["stage_statuses"]["late"], "failed")
            self.assertEqual(res_late["step_checkpoints"]["late"]["error_code"], "STEP_TIMEOUT")
            self.assertEqual(res_late["stage_statuses"]["fb2"], "ok")


if __name__ == "__main__":
    unittest.main()
