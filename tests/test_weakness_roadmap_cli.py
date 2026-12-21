"""Guard tests: weakness roadmap items 1-2 (canonical --file, --summary views).

Item 1: every command with a primary file target accepts canonical ``--file``
(legacy aliases kept); peer-file/directory/address exceptions are declared.
Item 2: ``--summary`` on inspect and sample-list audits keeps counts and
identities, projects sample detail away, and declares ``omissions``.
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)

# Command names whose primary target is a file: canonical --file must appear
# in their --help (parser-level, not just argv rewriting).
PRIMARY_FILE_COMMANDS = [
    "inspect", "deobfuscate", "dump", "scan-hybrid", "patch-binary",
    "sense", "sensory-audit",
    "subspace", "decompile", "decompile-circuit", "probe-trace", "wsp-audit",
    "patch-weights",
    "evidence-graph", "sig-verify", "slack-audit", "overlay-inspect",
    "inspect-slack", "py-bytecode", "py-dissect", "pe-forensics",
    "fuse-evidence", "triage", "triage-binary",
    "diagnose", "reg-import", "resolve-deps", "wer-inspect", "win-audit",
    "reg-audit", "file-locks", "dmp-inspect", "crash-rca",
    "deobfuscate-pcode", "ghidra-analyze", "ghidra-headless",
    "ghidra-similar", "ghidra-callgraph", "ghidra-dataflow",
]


def _help_text(cmd):
    from bintra_cli import registry
    handler = registry.resolve(cmd)
    assert handler is not None, cmd
    buf = io.StringIO()
    old_argv = sys.argv
    sys.argv = ["bintra", cmd, "--help"]
    try:
        with contextlib.redirect_stdout(buf):
            handler(cmd)
    except SystemExit as exc:
        assert exc.code in (0, None), (cmd, exc.code, buf.getvalue())
    finally:
        sys.argv = old_argv
    return buf.getvalue()


def _run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "cli", *args],
        capture_output=True, text=True, cwd=SRC, timeout=120,
    )


class TestCanonicalFileArg(unittest.TestCase):
    def test_primary_file_commands_advertise_canonical_file(self):
        missing = [c for c in PRIMARY_FILE_COMMANDS if "--file" not in _help_text(c)]
        self.assertEqual(missing, [])

    def test_declared_exceptions_keep_semantic_names(self):
        diff_help = _help_text("diff-weights")
        self.assertIn("--baseline", diff_help)
        self.assertIn("--patched", diff_help)
        self.assertIn("peer file", diff_help)
        self.assertIn("--baseline", _help_text("diff-binaries"))
        sig_help = _help_text("sig-audit")
        self.assertIn("--dir", sig_help)
        self.assertIn("directory", sig_help)
        self.assertIn("address", _help_text("pointer-scan"))

    def test_previously_missing_file_aliases_now_parse(self):
        # reg-audit only had --binary; ghidra-* export readers only --input.
        r = _run_cli("reg-audit", "--file", "/bin/true")
        self.assertNotIn("unrecognized", r.stderr)
        self.assertIn("status", json.loads(r.stdout))
        r = _run_cli("ghidra-callgraph", "--file", "/nonexistent-export.json")
        self.assertNotIn("required: --input", r.stderr)
        self.assertEqual(json.loads(r.stdout)["error_type"], "FileNotFoundError")

    def test_legacy_aliases_and_equals_form_still_work(self):
        for args in (("inspect", "--binary", "/bin/true"),
                     ("inspect", "--file=/bin/true"),
                     ("inspect", "/bin/true")):
            r = _run_cli(*args)
            self.assertEqual(r.returncode, 0, (args, r.stdout, r.stderr))
            self.assertEqual(json.loads(r.stdout)["format"], "ELF")

    def test_patch_weights_guard_sees_canonical_file_equals_form(self):
        # --file=<same as --output> must hit the in-place write guard, not slip past it.
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "model.safetensors")
            with open(target, "wb") as fh:
                fh.write(b"\x00" * 16)
            r = _run_cli("patch-weights", f"--file={target}", f"--output={target}",
                         "--tensor", "t")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("TARGET_WRITE_FORBIDDEN", r.stdout + r.stderr)

    def test_flag_helpers_handle_equals_form(self):
        from bintra_cli.commands._common import first_flag_value, flag_value, rename_flag
        argv = ["bintra", "x", "--binary=/bin/true", "--output", "o"]
        self.assertEqual(flag_value(argv, "--binary"), "/bin/true")
        self.assertEqual(first_flag_value(argv, ("--file", "--binary")), "/bin/true")
        rename_flag(argv, ("--binary",), "--file")
        self.assertIn("--file=/bin/true", argv)


class TestSummaryViews(unittest.TestCase):
    def test_summarize_report_declares_every_omission(self):
        from bintra_cli.commands._common import summarize_report
        report = {
            "status": "success",
            "total": 3,
            "services_sample": [
                {"service_name": "a", "state": "RUNNING", "display_name": "A", "pid": 1},
                {"service_name": "b", "state": "STOPPED", "display_name": "B", "pid": 2},
            ],
            "imports": {"libc.so.6": [f"sym{i}" for i in range(50)]},
            "note": "x" * 500,
            "opaque": [{"alpha": 1, "beta": 2}],
        }
        summary = summarize_report(report)
        self.assertTrue(summary["summary"])
        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["services_sample"][0]["service_name"], "a")
        self.assertNotIn("display_name", summary["services_sample"][0])
        self.assertEqual(summary["imports"]["libc.so.6"]["count"], 50)
        self.assertEqual(summary["opaque"], {"count": 1})
        joined = " ".join(summary["omissions"])
        for needle in ("services_sample", "display_name", "imports.libc.so.6", "note", "opaque"):
            self.assertIn(needle, joined)
        # Original report untouched.
        self.assertIn("display_name", report["services_sample"][0])

    def test_inspect_summary_cuts_bytes_and_declares_omissions(self):
        full = _run_cli("inspect", "--file", "/bin/true")
        summ = _run_cli("inspect", "/bin/true", "--summary")  # positional + summary
        self.assertEqual(full.returncode, 0, full.stderr)
        self.assertEqual(summ.returncode, 0, summ.stderr)
        data = json.loads(summ.stdout)
        self.assertTrue(data["summary"])
        self.assertTrue(any("sections" in o for o in data["omissions"]))
        self.assertEqual(data["sections_count"], json.loads(full.stdout)["sections_count"])
        self.assertLess(len(summ.stdout), len(full.stdout) // 2)

    def test_service_and_driver_summary_preserve_counts(self):
        for cmd, count_key in (("service-audit", "total_services_enumerated"),
                               ("driver-audit", "total_drivers_loaded")):
            full = _run_cli(cmd)
            summ = _run_cli(cmd, "--summary")
            self.assertEqual(summ.returncode, 0, (cmd, summ.stderr))
            full_data, summ_data = json.loads(full.stdout), json.loads(summ.stdout)
            self.assertTrue(summ_data["summary"])
            self.assertIn("omissions", summ_data)
            if count_key in full_data:
                self.assertEqual(summ_data[count_key], full_data[count_key])
                self.assertLess(len(summ.stdout), len(full.stdout))

    def test_dev_list_summary_forces_json_and_cuts_bytes(self):
        full = _run_cli("dev-list", "--format", "json")
        summ = _run_cli("dev-list", "--summary")  # default format is md; summary wins
        self.assertEqual(summ.returncode, 0, summ.stderr)
        data = json.loads(summ.stdout)
        self.assertTrue(data["summary"])
        self.assertEqual(data["total_devices"], json.loads(full.stdout)["total_devices"])
        self.assertLess(len(summ.stdout), len(full.stdout))


if __name__ == "__main__":
    unittest.main()
