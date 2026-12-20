"""Check a direct Ghidra probe against two BINTRA v1 reports. No target execution."""
import argparse
import hashlib
import json
import re
from pathlib import Path


def compare(folder, index, sample):
    log = (folder / "native" / f"probe{index}.log").read_text(encoding="utf8", errors="replace")
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    if re.findall(r"compat_sha256=([0-9a-f]{64})", log.lower()) != [digest]:
        raise ValueError("native_sample_mismatch")
    count, = re.findall(r"COMPAT_FUNCTIONS=(\d+)", log)
    stages = ("Analysis succeeded", "Post-analysis succeeded", "Import succeeded")
    complete = all("REPORT: " + stage in log for stage in stages)
    observed = {"invalid_symbol_count": "ERROR Invalid symbol count:",
                "nt_header_mapping_failed": "Error laying down NT header:",
                "pcode_warning": "pcode error at", "script_load_warning": "GhidraScriptLoadException:"}
    diagnostics = sorted(code for code, marker in observed.items() if marker in log)
    reports = {}
    for mode in ("cli", "mcp"):
        raw = json.loads((folder / f"{mode}_case{index}.json").read_text(encoding="utf-8-sig"))
        if raw["tool"] != "bintra_ghidra_headless":
            raise ValueError("unexpected_tool")
        data = raw["data"]
        reports[mode] = {key: data[key] for key in (
            "exit_code", "bridge_completed", "project_cleaned", "enumerated_functions_count",
            "analyzed_functions_count", "ghidra_diagnostics", "status")}
        reports[mode]["coverage"] = raw["coverage"]
    cli = reports["cli"]
    agreement = (complete and cli == reports["mcp"] and cli["exit_code"] == 0
                 and cli["bridge_completed"] and cli["project_cleaned"]
                 and cli["enumerated_functions_count"] == int(count)
                 and cli["ghidra_diagnostics"] == diagnostics)
    return {"sample": sample.name, "sha256": digest, "native_analysis_completed": complete,
            "native_enumerated": int(count), "native_diagnostics": diagnostics,
            **reports, "enumeration_and_diagnostics_agree": agreement}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("samples", nargs="+", type=Path)
    args = parser.parse_args()
    rows = [compare(args.folder, i, path) for i, path in enumerate(args.samples)]
    print(json.dumps(rows, indent=2))
    raise SystemExit(0 if all(row["enumeration_and_diagnostics_agree"] for row in rows) else 1)
