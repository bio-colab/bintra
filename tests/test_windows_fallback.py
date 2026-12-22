"""Read-only Windows file-use fallback, exercised independently of Restart Manager."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from security import ExecutionGuard
from windows_intelligence.process_intelligence import FileUsageInspector as Inspector


@unittest.skipUnless(sys.platform == 'win32', 'Windows native file-use query')
class FileUseTests(unittest.TestCase):
    def test_fallback_contract(self):
        api = Mock()
        api.RmStartSession.return_value = 29
        with tempfile.TemporaryDirectory() as folder, patch.object(Inspector, '_get_restart_manager', return_value=api):
            path = Path(folder) / 'sample.bin'
            path.write_bytes(b'test')
            with ExecutionGuard.scoped_session(target_binary_path=str(path)):
                def report():
                    r = Inspector.inspect_file_locks(str(path))
                    self.assertEqual(r['status'], 'success', r)
                    self.assertEqual(r['restart_manager_error']['win32_error'], 29)
                    self.assertFalse(r['usage_breakdown']['has_restart_manager_handle'])
                    self.assertNotIn('RESTART_MANAGER_HANDLE', r['usage_classifications'])
                    return r
                self.assertFalse(report()['is_locked'])
                with path.open('rb'):
                    d = report()
                    self.assertIn(os.getpid(), [p['process_id'] for p in d['locking_processes']])
                    self.assertTrue(d['is_locked'])
                    self.assertFalse(d['usage_breakdown']['has_exclusive_lock'])
                self.assertFalse(report()['is_locked'])
                with patch.object(Inspector, '_file_user_pids', side_effect=OSError('test failure')):
                    d = Inspector.inspect_file_locks(str(path))
                    self.assertEqual(d['status'], 'error')
                    self.assertNotIn('is_locked', d)
                self.assertEqual(path.read_bytes(), b'test')
                api.RmEndSession.assert_not_called()

class BridgeContracts(unittest.TestCase):
    def test_decorated_metrics(self):
        from ghidra_headless_runner import GhidraHeadlessRunner as Runner
        report=Runner.parse_bridge_metrics(
            "INFO BintraGhidraBridge.class> Extracted High P-Code & Full CFG for 3 / 4 functions. (GhidraScript)\n"
            "INFO BintraGhidraBridge.class> * Proven Invariant Tautologies (Opaque Predicates): 2 (GhidraScript)\n"
            "INFO BintraGhidraBridge.class> * Control Flow Flattening (CFF) Backbones: 1 (GhidraScript)")
        self.assertEqual(report['analyzed_functions_count'],3)
        self.assertEqual(report['total_functions_count'],4)
        self.assertFalse(report['extraction_partial'])
        self.assertEqual(report['opaque_predicates_detected'],2)
        self.assertEqual(report['cff_backbones_detected'],1)

    def test_auxiliary_script_warning_is_not_bridge_failure(self):
        from ghidra_headless_runner import GhidraHeadlessRunner as Runner
        from subprocess import CompletedProcess
        warning = 'ghidra.app.script.GhidraScriptLoadException: Failed to get OSGi bundle containing script: D:/scripts/Other.java'
        success = ('WARN  ' + warning + ' (java)\nINFO  REPORT: Analysis succeeded for file: fixture\n'
                   'INFO BintraGhidraBridge.class> [Bintra] Analysis Complete: (GhidraScript)\n'
                   'INFO  REPORT: Post-analysis succeeded for file: fixture')
        for log, fail in [(success, False), (success + '\nERROR REPORT SCRIPT ERROR: broken', True),
                          (success.replace('Other.java', 'BintraGhidraBridge.java'), True),
                          (success.replace('Analysis Complete:', 'Not complete'), True)]:
            with self.subTest(fail=fail), ExecutionGuard.scoped_session(target_binary_path=sys.executable), \
                    patch.object(Runner,'discover_headless_binary',return_value=Path(sys.executable)), \
                    patch('subprocess.run',return_value=CompletedProcess([],0,log,warning)):
                d=Runner.run(sys.executable)
                self.assertEqual(d['is_error'], fail)
                if not fail:
                    self.assertTrue(d['analysis_warnings'])
                    self.assertEqual(d['status'], 'partial_success')

    def test_extraction_coverage_survives_successful_exit(self):
        from ghidra_headless_runner import GhidraHeadlessRunner as Runner
        from subprocess import CompletedProcess
        for counts, total, expected in (("1 / 3", 3, "partial_success"), ("1/1", 1, "ok"),
                                        ("0/0", 0, "partial_success"), ("4/1", None, "partial_success"),
                                        ("unknown", None, "partial_success")):
            log = (f"INFO Extracted High P-Code & Full CFG for {counts} functions.\n"
                   "INFO [Bintra] Analysis Complete:")
            with self.subTest(counts=counts), ExecutionGuard.scoped_session(target_binary_path=sys.executable), \
                    patch.object(Runner, "discover_headless_binary", return_value=Path(sys.executable)), \
                    patch("subprocess.run", return_value=CompletedProcess([], 0, log, "")):
                result = Runner.run(sys.executable)
                self.assertEqual(result["enumerated_functions_count"], total)
                self.assertEqual(result["status"], expected)
                self.assertEqual(result["exit_code"], 0)

    def test_loader_diagnostics_are_deduplicated(self):
        from ghidra_headless_runner import GhidraHeadlessRunner as Runner
        log = ("ERROR Invalid symbol count: bad\n" * 3
               + "Error laying down NT header: failed\n"
               + "WARN  Decompiling fixture, pcode error at 0\n")
        _, total, diagnostics = Runner._bridge_summary(log)
        self.assertIsNone(total)
        self.assertEqual(diagnostics, ["invalid_symbol_count", "nt_header_mapping_failed", "pcode_warning"])

    def test_generic_warn_lines_are_declared_not_dropped(self):
        # Measured 2026-12-18: 9 WARN lines in stdout, zero declared.
        from ghidra_headless_runner import GhidraHeadlessRunner as Runner
        from subprocess import CompletedProcess
        log = ('WARN  Failed to load PDB symbols for fixture (PdbUniversalAnalyzer)\n'
               'WARN  No symbols were loaded (SymbolAnalyzer)\n'
               'INFO  REPORT: Analysis succeeded for file: fixture\n'
               'INFO BintraGhidraBridge.class> [Bintra] Analysis Complete: (GhidraScript)\n'
               'INFO  REPORT: Post-analysis succeeded for file: fixture')
        # stderr mirrors the first warning without the WARN prefix form.
        mirror = 'WARN  Failed to load PDB symbols for fixture (PdbUniversalAnalyzer) (java)'
        with ExecutionGuard.scoped_session(target_binary_path=sys.executable), \
                patch.object(Runner,'discover_headless_binary',return_value=Path(sys.executable)), \
                patch('subprocess.run',return_value=CompletedProcess([],0,log,mirror)):
            d=Runner.run(sys.executable)
        self.assertFalse(d['is_error'])
        self.assertEqual(d['analysis_warnings_count'], 2)
        self.assertEqual(len(d['analysis_warnings']), 2)
        self.assertEqual(d['status'], 'partial_success')

    def test_warn_with_script_error_marker_still_fails(self):
        from ghidra_headless_runner import GhidraHeadlessRunner as Runner
        from subprocess import CompletedProcess
        log = ('WARN  java.lang.NullPointerException in analyzer (java)\n'
               'INFO  REPORT: Analysis succeeded for file: fixture\n'
               'INFO BintraGhidraBridge.class> [Bintra] Analysis Complete: (GhidraScript)\n'
               'INFO  REPORT: Post-analysis succeeded for file: fixture')
        with ExecutionGuard.scoped_session(target_binary_path=sys.executable), \
                patch.object(Runner,'discover_headless_binary',return_value=Path(sys.executable)), \
                patch('subprocess.run',return_value=CompletedProcess([],0,log,'')):
            d=Runner.run(sys.executable)
        self.assertTrue(d['is_error'])
        self.assertEqual(d['analysis_warnings_count'], 1)
