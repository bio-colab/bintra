"""Windows PyGhidra integration check. Uses isolated, empty loopback queues."""
import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from ghidra_live_bridge import GhidraLiveBridgeServer, GhidraLiveBridgeClient
from security import ExecutionGuard
from ghidra_headless_runner import GhidraHeadlessRunner, _headless_env, check_environment


def execute(project, program):
    from generic.jar import ResourceFile
    from ghidra.app.script import GhidraScriptUtil, GhidraState, ScriptControls
    from java.io import File, PrintWriter, StringWriter
    from ghidra.util.exception import CancelledException

    source = ResourceFile(File(str(ROOT / "ghidra_scripts/BintraLiveBridgeService.py")))
    writer = StringWriter()
    output = PrintWriter(writer, True)
    GhidraScriptUtil.acquireBundleHostReference()
    try:
        provider = GhidraScriptUtil.getProvider(source)
        script = provider.getScriptInstance(source, output)
        state = GhidraState(None, project, program, None, None, None)
        timer = pyghidra.task_monitor(5)
        controls = ScriptControls(output, output, timer)
        try:
            script.execute(state, controls)
        except CancelledException:
            if not timer.isCancelled():
                raise
        return str(writer)
    finally:
        GhidraScriptUtil.releaseBundleHostReference()


def probe(project, program, path, folder):
    from ghidra.framework import Application

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    expected = {"program_name": path.name, "program_sha256": digest,
                "language_id": str(program.getLanguageID()),
                "architecture": str(program.getLanguage().getProcessor()),
                "image_base": hex(program.getImageBase().getOffset()),
                "ghidra_version": str(Application.getApplicationVersion())}
    if str(program.getExecutableSHA256()).lower() != digest:
        raise ValueError("sample_mismatch")
    server = GhidraLiveBridgeServer(port=0)
    marker = folder / "marker.json"
    original = {k: os.getenv(k) for k in ("BINTRA_BRIDGE_URL", "BINTRA_BRIDGE_TOKEN")}
    try:
        server.start(marker_path=str(marker), publish_temp_marker=False)
        url = f"http://127.0.0.1:{server.port}"
        os.environ.update(BINTRA_BRIDGE_URL=url, BINTRA_BRIDGE_TOKEN=server.auth_token)
        client = GhidraLiveBridgeClient(bridge_url=url, auth_token=server.auth_token)
        before = program.getModificationNumber()
        output = execute(project, program)
        status = client.get_status()
        meta = status["client_metadata"] or {}
        checks = {"identity": all(meta.get(k) == v for k, v in expected.items()),
                  "registered": status["client_connected"],
                  "polling": server.last_client_heartbeat > meta.get("registered_at", float("inf")),
                  "cancelled": "listener cancelled by user" in output,
                  "queue_empty": status["queued_commands_count"] == 0,
                  "unchanged": before == program.getModificationNumber() and
                  hashlib.sha256(path.read_bytes()).hexdigest() == digest}
        if not all(checks.values()):
            print(output[-1200:], file=sys.stderr)
    finally:
        server.stop()
        for key, value in original.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    checks["cleaned"] = not marker.exists() and not server.is_running
    return {"direct": expected, "live": {k: meta.get(k) for k in expected}, "checks": checks}


def run(path, root):
    from java.io import File
    with tempfile.TemporaryDirectory(dir=root) as temp, ExecutionGuard.scoped_session(str(path), temp):
        with pyghidra.open_project(temp, "Probe", create=True) as project:
            loader = pyghidra.program_loader().project(project).source(File(str(path)))
            with loader.load() as loaded:
                loaded.save(pyghidra.task_monitor())
            with pyghidra.program_context(project, "/" + path.name) as program:
                pyghidra.analyze(program)
                return probe(project, program, path, Path(temp))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("samples", nargs="+", type=Path)
    args = parser.parse_args()
    # This standalone probe owns the JVM process. Validate before importing PyGhidra.
    launcher = GhidraHeadlessRunner.discover_headless_binary()
    if launcher is None:
        raise SystemExit("launcher_missing")
    for sample in args.samples:
        env = _headless_env()
        check = check_environment(launcher.absolute(), sample, args.output.resolve().parent, env, live=True)
        if check["issues"]:
            print(json.dumps(check), file=sys.stderr)
            raise SystemExit(1)
    os.environ.update(env)
    import pyghidra
    pyghidra.start()
    rows = [run(path.resolve(), args.output.resolve().parent) for path in args.samples]
    args.output.write_text(json.dumps(rows, indent=2), encoding="utf8")
    raise SystemExit(0 if all(all(row["checks"].values()) for row in rows) else 1)
