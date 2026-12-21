import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from subprocess import CompletedProcess

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ghidra_headless_runner import check_environment, GhidraHeadlessRunner
from security import ExecutionGuard


class PreflightTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.target = self.root / "sample.bin"
        self.target.write_bytes(b"example")
        self.install = self.root / "runtime"
        self.launcher = self.install / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
        self.launcher.parent.mkdir(parents=True)
        self.launcher.touch()
        self.launcher.chmod(0o700)
        (self.launcher.parent / "LaunchSupport.jar").touch()
        props = self.install / "Ghidra/application.properties"
        props.parent.mkdir()
        props.write_text("application.version=12.2\napplication.java.min=25\napplication.java.max=26\n")
        self.home = self.root / "jdk"
        (self.home / "bin").mkdir(parents=True)
        for name in ("java", "javac"):
            (self.home / "bin" / (name + (".exe" if os.name == "nt" else ""))).touch()
        self.env = {"JAVA_HOME": str(self.home)}
        self.projects = self.root / "projects"

    def check(self, output):
        with patch("subprocess.run", return_value=CompletedProcess([], 0, output, "")):
            return check_environment(self.launcher, self.target, self.projects, self.env)

    def test_limits(self):
        for major in (17, 25, 26, 27):
            result = self.check(f"jdk={major}\nbits=64\n")
            self.assertEqual("java_version_incompatible" in result["issues"], major not in (25, 26))
        self.assertIn("java_requires_64bit", self.check("jdk=25\nbits=32")["issues"])
        self.assertIn("java_probe_failed", self.check("")["issues"])

    def test_missing_jdk_target_and_workspace(self):
        self.env["JAVA_HOME"] = str(self.root / "missing")
        self.target.unlink()
        self.projects.touch()
        issues = self.check("")["issues"]
        self.assertTrue({"jdk_incomplete", "target_unreadable", "project_not_writable"} <= set(issues))

    def test_block_before_registration(self):
        result = CompletedProcess([], 0, "jdk=25\nbits=64\nissue=java_library_access_denied\n", "")
        with ExecutionGuard.scoped_session(str(self.target), str(self.projects)), \
                patch("ghidra_headless_runner._headless_env", return_value=self.env), \
                patch("subprocess.run", return_value=result) as process, \
                patch("security.GhidraProjectGuard.register_and_prepare_project") as register:
            report = GhidraHeadlessRunner.run(str(self.target), ghidra_path=str(self.install))
        self.assertFalse(report["analysis_started"])
        self.assertTrue(report["is_error"])
        self.assertIn("java_library_access_denied", report["preflight"]["issues"])
        register.assert_not_called()
        process.assert_called_once()

    def test_live_python_compatibility(self):
        props = self.install / "Ghidra/application.properties"
        with props.open("a") as stream:
            stream.write("application.python.supported=1.0,2.5\n")
        completed = CompletedProcess([], 0, "jdk=25\nbits=64", "")
        with patch("subprocess.run", return_value=completed):
            report = check_environment(self.launcher, self.target, self.projects, self.env, live=True)
        self.assertIn("python_version_incompatible", report["issues"])
        self.assertIn("pyghidra_provider_missing", report["issues"])

    def test_timeout_and_explicit_invalid_installation(self):
        import subprocess
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("java", 1)):
            report = check_environment(self.launcher, self.target, self.projects, self.env)
        self.assertIn("java_probe_timeout", report["issues"])
        self.assertIsNone(GhidraHeadlessRunner.discover_headless_binary(str(self.root / "absent")))
