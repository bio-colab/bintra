"""Record anonymous PE predictions without loading the reference archive."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from mcp_server import BintraMcpServer


def predict(server, path):
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    with tempfile.TemporaryDirectory() as folder:
        sample = Path(folder) / "sample.exe"
        sample.write_bytes(raw)
        cli = json.loads(subprocess.check_output(
            [sys.executable, "-B", str(ROOT / "src/cli.py"), "inspect", "--file", str(sample)],
            cwd=ROOT, timeout=60))
        mcp = server.handle_tools_call({
            "name": "bintra_inspect_binary", "arguments": {"file_path": str(sample)},
            "_meta": {"bintra/agent-v1": True},
        })["structuredContent"]
        for report in (cli, mcp):
            if report["execution"] != "completed" or report["data"].get("sha256") != digest:
                raise ValueError("inspection_failed")
        result = cli["data"]["text_editor_evidence"]
        if result != mcp["data"]["text_editor_evidence"] or sample.read_bytes() != raw:
            raise ValueError("inconsistent_inspection")
    return {"sha256": digest, "size": len(raw), "subsystem": cli["data"]["subsystem"],
            "cli_mcp_equal": True, "prediction": result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("samples", type=Path, nargs="+")
    args = parser.parse_args()
    os.environ["BINTRA_REPORT_VERSION"] = "1"
    os.environ["BINTRA_REPORT_GROUPS"] = "all"
    server = BintraMcpServer()
    rows = [predict(server, path) for path in args.samples]
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(rows, stream, indent=2)
        stream.write("\n")
    print(hashlib.sha256(args.output.read_bytes()).hexdigest())
