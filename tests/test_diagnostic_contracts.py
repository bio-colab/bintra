import contextlib
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from windows_intelligence.evidence_engine import causality_synthesizer as cs
from windows_intelligence.process_intelligence import ProcessInventory, FileUsageInspector
from security import ExecutionGuard
from bintra_cli.commands.ghidra import cmd_ghidra_headless


class TestDiagnosticContracts(unittest.TestCase):
    def dossier(self, wow, process, locks):
        with contextlib.ExitStack() as ctx:
            ctx.enter_context(ExecutionGuard.scoped_session(target_binary_path=sys.executable))
            for obj, key, result in [
                (cs.WindowsOSProfiler, 'profile', {'kernel': {'build_number': 123}, 'process_wow64': wow}),
                (cs.WindowsOSProfiler, 'get_resources', {'memory': {'pressure': 'low'}}),
                (cs.WindowsDependencyResolver, 'audit_dependencies', {'missing_dlls_count': 0}),
                (cs.WindowsDeviceInspector, 'audit', {}),
                (cs.WindowsSecurityInspector, 'audit', {}),
                (FileUsageInspector, 'inspect_file_locks', locks),
                (ProcessInventory, 'find_processes_by_file', [process]),
                (cs.EventLogCollector, 'query_application_errors', []),
                (cs.EventLogCollector, 'query_wer_events', []),
                (cs.MiniDumpParser, 'audit_dumps', {}),
            ]:
                ctx.enter_context(patch.object(obj, key, return_value=result))
            return cs.CausalitySynthesizer.synthesize_dossier(sys.executable)

    def test_process(self):
        for field in ('executable_name', 'exe_name'):
            d = self.dossier({'is_wow64': False}, {field:'example.exe','process_id':17}, {'is_locked':False})
            self.assertIn("example.exe", str(d['epistemic_classification']['facts']))
            self.assertIn("Running: example.exe", str(d['evidence_graph']))
            self.assertEqual(d["verdict"], "HEALTHY_ENVIRONMENT")

    def test_wow64(self):
        for state in (False, True):
            d = self.dossier({'is_wow64': state}, {'process_id':22}, {'is_locked':False})
            self.assertIn("WOW64: "+str(state), str(d['epistemic_classification']['observations']))
            node = next(n for n in d['evidence_graph']['nodes'] if n['id']=='HOST_OS')
            self.assertIs(node['properties']['is_wow64'], state)

    def test_lock_error(self):
        d = self.dossier({}, {'process_id':34}, {'status':'error','error':'unavailable 31'})
        self.assertIn('unavailable 31', str(d['unknowns']))
        self.assertNotEqual(d["verdict"], "HEALTHY_ENVIRONMENT")
        self.assertNotIn("('None')", str(d['epistemic_classification']))

    def test_lock_name(self):
        d = self.dossier({}, {'process_id':9}, {'is_locked':True,'locking_processes':[{'application_name':'Editor','process_id':87}]})
        self.assertIn('Editor', str(d['epistemic_classification']['facts']))
        self.assertIn('Editor', str(d['evidence_graph']))

    def test_headless_json(self):
        for code in (0, 1, 124):
            result = dict(exit_code=code, raw_returncode=code, is_error=bool(code), is_timeout=code==124,
                          project_cleaned=True, project_name='test', stdout='log', stderr='', script_error_detected=False)
            buf=io.StringIO()
            with ExecutionGuard.scoped_session(target_binary_path=sys.executable), patch('ghidra_headless_runner.GhidraHeadlessRunner.run',return_value=result), \
                    patch.object(sys,'argv',['bintra','ghidra-headless','--binary',sys.executable]), contextlib.redirect_stdout(buf), \
                    contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ex:
                cmd_ghidra_headless('ghidra-headless')
            self.assertEqual(ex.exception.code, code)
            self.assertEqual(json.loads(buf.getvalue())['exit_code'],code)


    def test_headless_workspace(self):
        import cli
        from security import GhidraProjectGuard
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            target = str(Path(tmp) / "fixture.exe")
            Path(target).write_bytes(b'MZ')
            def inspect_scope(**kwargs):
                project = Path(GhidraProjectGuard.resolve_project_dir(None))
                self.assertFalse(any(p.startswith(".") for p in project.parts))
                if explicit:
                    self.assertEqual(project.parent, Path(explicit).resolve())
                return dict(exit_code=0)
            for explicit in (None, str(Path(tmp).parent / 'custom-output')):
                args = ['bintra','ghidra-headless','--binary',target]
                if explicit:
                    args += ['--workspace', explicit]
                with patch('ghidra_headless_runner.GhidraHeadlessRunner.run',side_effect=inspect_scope), \
                        patch.object(sys,'argv',args), contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as ex:
                    cli.main()
                self.assertEqual(ex.exception.code, 0)

    def test_name_only_match_is_not_a_fact(self):
        process = dict(process_id=777, executable_name='example.exe', match_confidence='BASENAME_FALLBACK_UNVERIFIED_PATH')
        d = self.dossier({}, process, {'is_locked':False})
        self.assertNotIn('777', str(d['epistemic_classification']['facts']))
        self.assertIn('777', str(d['unknowns']))
        self.assertNotIn('PROC:777', str(d['evidence_graph']))

    def test_mcp_headless_workspace(self):
        from mcp_server import BintraMcpServer
        from security import GhidraProjectGuard
        from tempfile import TemporaryDirectory
        def inspect_scope(**kwargs):
            visited.append(Path(GhidraProjectGuard.resolve_project_dir(None)))
            return dict(exit_code=0,timeout_seconds=60,is_timeout=False,script_error_detected=False,
                        is_error=False,project_cleaned=True,project_name='fixture',analyzed_functions_count=1,
                        opaque_predicates_detected=0,cff_backbones_detected=0,stdout='',stderr='')
        with TemporaryDirectory() as tmp, patch.dict("os.environ", {"BINTRA_MCP_WORKSPACE":""}):
            for explicit in (None,tmp):
                visited=[]
                server=BintraMcpServer(workspace_root=explicit)
                with patch("ghidra_headless_runner.GhidraHeadlessRunner.run",side_effect=inspect_scope):
                    response=server.handle_tools_call({"name":"bintra_ghidra_headless","arguments":{"binary_path":sys.executable}})
                self.assertFalse(response["isError"], response)
                self.assertEqual(len(visited),1)
                if explicit:
                    self.assertEqual(visited[0].parent, Path(tmp).resolve())
                else:
                    self.assertNotIn(".bintra",visited[0].parts)

    def test_headless_cpu_option_not_script_argument(self):
        from ghidra_headless_runner import GhidraHeadlessRunner
        from subprocess import CompletedProcess
        with ExecutionGuard.scoped_session(target_binary_path=sys.executable), \
                patch.object(GhidraHeadlessRunner, 'discover_headless_binary', return_value=Path(sys.executable)), \
                patch('subprocess.run',return_value=CompletedProcess([],0,'','')):
            d=GhidraHeadlessRunner.run(binary_path=sys.executable,max_cpu=2,script_args=["fixture"])
        cmd=d["command"]
        args=cmd[cmd.index("-postScript")+2:]
        self.assertEqual(args[0], "fixture")
        self.assertTrue(any(a.startswith("budget_seconds=") for a in args))
        self.assertTrue(any(a.startswith("max_functions=") for a in args))
        self.assertLess(cmd.index("-max-cpu" if "-max-cpu" in cmd else "-maxCpu"),cmd.index("-postScript"))

    def test_shared_user_does_not_prove_exclusivity(self):
        report = self.dossier({'is_wow64':False}, {'process_id':31}, {
            'status':'success', 'is_locked':True, 'audit_method':'WINDOWS_FILE_USER_PIDS',
            'restart_manager_error':{'win32_error':29}, 'usage_breakdown':{'has_exclusive_lock':False},
            'locking_processes':[{'process_id':10, 'application_name':'reader'}]})
        self.assertNotEqual(report['verdict'], 'FILE_LOCKED_BY_ACTIVE_PROCESS')
        self.assertNotIn('LOCKED_BY', str(report['evidence_graph']))
        self.assertIn('FILE_IN_USE_BY', str(report['evidence_graph']))
        self.assertIn('Restart Manager', str(report['epistemic_classification']['observations']))
