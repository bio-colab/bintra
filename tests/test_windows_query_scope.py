import os
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from bintra_mcp.tools.binary import BinaryToolsMixin
from bintra_mcp.tools.devices import DevicesToolsMixin
from pe_deep_forensics import SemanticBinaryDiffer
from windows_intelligence import WindowsDependencyResolver

CSC = Path(os.environ.get("SystemRoot", "C:/Windows")) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"


class MetadataBounds(unittest.TestCase):
    def test_invalid_headers(self):
        from windows_intelligence.managed_dependencies import _assemblies
        for payload in (b"", b"BSJB", b"BSJB" + bytes(16)):
            with self.assertRaises((ValueError, struct.error)):
                _assemblies(payload)

    def test_assembly_indices(self):
        from windows_intelligence.managed_dependencies import _assemblies
        for wide in (False, True):
            idx = "I" if wide else "H"
            strings = b"\0Sample\0Private\0"
            tables = struct.pack("<IBBBBQQII", 0, 2, 0, int(wide), 1, (1 << 32) | (1 << 35), 0, 1, 1)
            tables += struct.pack("<I4HIH"+idx*2, 0, 1, 2, 3, 4, 0, 0, 1, 0)
            tables += struct.pack("<4HIH"+idx*2+"H", 5, 6, 7, 8, 0, 0, 8, 0, 0)
            header = struct.pack("<4sHHIIHH", b"BSJB", 1, 1, 0, 0, 0, 2)
            header += struct.pack("<II4s", 52, len(tables), b"#~")
            header += struct.pack("<II12s", 52 + len(tables), len(strings), b"#Strings")
            data = header + tables + strings
            self.assertEqual(_assemblies(data), (("Sample", "1.2.3.4"), [("Private", "5.6.7.8")]))
            with self.assertRaises(ValueError):
                _assemblies(data[:-1])


@unittest.skipUnless(sys.platform == "win32", "Windows integration")
class QueryScope(unittest.TestCase):
    def test_image_path(self):
        from windows_intelligence.process_intelligence import TaskManagerInspector
        r = TaskManagerInspector.get_process_details(os.getpid(), fields=["image_path"])
        self.assertTrue(os.path.samefile(r["image_path"], sys.executable))
        self.assertNotIn("memory", r)

    def test_window_classes(self):
        from windows_intelligence.process_intelligence import TaskManagerInspector
        r = TaskManagerInspector.get_process_details(os.getpid(), fields=["window_classes"])
        self.assertEqual(r["window_scope"], "current_desktop")
        self.assertIsInstance(r["window_classes"], list)
        self.assertNotIn("command_line", r)

    def test_port(self):
        call = DevicesToolsMixin()._tool_network_connections
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            port = sock.getsockname()[1]
            result = call("", {"local_port": port})
            self.assertEqual(result["filter_local_port"], port)
            self.assertTrue(any(r["pid"] == os.getpid() for r in result["connections"]))
            self.assertTrue(all(r["local_port"] == port for r in result["connections"]))
            self.assertEqual(result["total_connections"], result["ipv4_count"] + result["ipv6_count"])
        with self.assertRaises(ValueError):
            call("", {"local_port": 65536})

    def test_import_names(self):
        path = str(Path(os.environ["SystemRoot"]) / "System32/cmd.exe")
        result = BinaryToolsMixin()._tool_inspect_binary("", {"file_path": path, "imports_only": True})
        self.assertTrue(result["import_names"])
        self.assertNotIn("sections", result)
        self.assertNotIn("security_authenticode", result)

    @unittest.skipUnless(CSC.is_file(), "Framework compiler")
    def test_managed_local(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            def build(name, source, *args):
                (root / "part.cs").write_text(source)
                subprocess.run([str(CSC), "/nologo", "/out:" + name, *args, "part.cs"],
                               cwd=td, check=True, capture_output=True, timeout=30)
            lib = "public class Kit {public static int F(){return 4;}}"
            build("LocalKit.dll", lib, "/target:library", "/platform:x64")
            build("Use.exe", "class App {static int Main(){return Kit.F();}}",
                  "/reference:LocalKit.dll", "/platform:x64")
            p = str(root / "Use.exe")
            def result():
                r = WindowsDependencyResolver.audit_dependencies(p)
                self.assertNotEqual(r["verdict"], "HEALTHY")
                return next(x for x in r["managed"]["references"] if x["name"] == "LocalKit")
            self.assertEqual(result()["state"], "local_candidate")
            (root / "LocalKit.dll").unlink()
            self.assertEqual(result()["state"], "not_found_locally")
            build("LocalKit.dll", lib, "/target:library", "/platform:x86")
            self.assertEqual(result()["state"], "architecture_mismatch")
            build("LocalKit.dll", lib, "/target:library", "/platform:anycpu")
            self.assertEqual(result()["state"], "local_candidate")
            build("Other.exe", "class App {static int Main(){return 5;}}", "/platform:x64")
            diff = SemanticBinaryDiffer().diff_pe_binaries(p, str(root / "Other.exe"))
            self.assertFalse(diff["identical_sha256"])
            self.assertFalse(diff["behavioral_equivalence_established"])
            self.assertIsNone(diff["pe_semantic_similarity"])
            self.assertIsNone(diff["functions_diff"]["mean_cosine_similarity"])
