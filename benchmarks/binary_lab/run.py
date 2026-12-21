"""Run inside the checkout. Never executes a generated binary."""
import json
import os
from pathlib import Path
from statistics import median
import sys
from time import perf_counter_ns

import tiktoken
import reference as ref
from map_view import render

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "src"))
for setting in ("BINTRA_REPORT_VERSION", "BINTRA_REPORT_GROUPS", "BINTRA_COMPACT_OUTPUT"):
    os.environ.pop(setting, None)

from binary_neural_engine import BinaryFormatInspector as Inspector, ContinuousDeobfuscator as Detector, SensoryCortex
from ghidra_pcode_vectorizer import PcodeDeobfuscator
from mcp_server import BintraMcpServer

ENC = tiktoken.get_encoding("cl100k_base")
PE = ROOT/"stages.bin"
MAP = ROOT/"map_le.bin"
SERVER = BintraMcpServer(workspace_root=str(ROOT))


def tokens(value):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return len(ENC.encode_ordinary(text))


def call(tool, path=PE, **args):
    if path:
        args["file_path"] = str(path)
    reply = SERVER.handle_tools_call(dict(name="bintra_"+tool, arguments=args))
    text = reply["content"][0]["text"]
    data = json.loads(text)
    if reply.get("isError") or data.get("error"):
        raise ValueError(text[:240])
    return data, tokens(text)


def bench(plain, candidate, rounds=11):
    funcs = plain, candidate
    for f in funcs:
        f()
    times = [[], []]
    for i in range(rounds):
        for j in (i % 2, 1-i % 2):
            start = perf_counter_ns()
            funcs[j]()
            times[j].append((perf_counter_ns()-start)/1e6)
    return dict(zip(("reference_ms", "bintra_ms"), (round(median(t), 4) for t in times)))


def map_scan(path, data):
    grid = ref.grid(data)
    basic, t1 = call("inspect_binary", path)
    sensory, t2 = call("sensory_audit", path, summary_only=True)
    hybrid, t3 = call("scan_hybrid", path)
    # Look only for structured map evidence, never substring matches in the file name.
    def keys(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                yield k
                yield from keys(v)
        elif isinstance(obj, list):
            for v in obj:
                yield from keys(v)
    fields = set(keys([basic, sensory, hybrid])) & {"x_axis", "y_axis", "grid", "calibration_maps", "cells"}
    result = dict(format=basic["format"], map_fields=sorted(fields), three_response_tokens=t1+t2+t3,
                  reference_grid=grid and [grid["offset"], grid["order"], len(grid["cells"])])
    scan = basic.get("maps", {})
    found = scan.get("candidates", [])
    result["native_candidates"] = len(found)
    result["incomplete_grid"] = bool(scan.get("incomplete"))
    if not grid:
        assert not found and result["incomplete_grid"]
    if grid:
        assert len(found) == 1
        item = found[0]
        assert item["byte_order"] == grid["order"] and item["offset"] == grid["offset"]
        assert item["x_axis"] == list(grid["x"]) and item["y_axis"] == list(grid["y"])
        assert item["shape"] == [len(grid["y"]), len(grid["x"])]
        result["native_grid"] = [item["offset"], item["byte_order"], item["shape"]]
        # Explicitly assisted: offset and shape from the independent decoder.
        dump, cost = call("dump_bytes", path, offset=grid["offset"]-64, length=576)
        extracted = bytes.fromhex(dump["hex"])
        guided = ref.grid(extracted)
        result.update(guided_tokens=cost, guided_cells_equal=guided is not None and
                      all(guided[k] == grid[k] for k in ("x", "y", "cells")),
                      raw_hex_tokens=tokens(data.hex()), window_hex_tokens=tokens(extracted.hex()))
    return result


def branch_report(blob):
    expected = ref.branches(blob)
    detected = []
    for i in range(0, len(blob), 32):
        matches = Detector.analyze_opaque_predicates(blob[i:i+32], is_64bit=True)
        detected.append(None if not matches else matches[0]["type"].endswith("_TRUE"))
    pcode = {}
    for label, ops in {
        "quadratic": [("INT_MULT", "x", "x", "q"), ("INT_ADD", "q", "x", "u"),
                      ("INT_AND", "u", "1", "v"), ("INT_EQUAL", "v", "0", "flag")],
        "xor_same": [("INT_XOR", "x", "x", "flag")],
        "xor_different": [("INT_XOR", "x", "y", "flag")],
    }.items():
        code = [dict(opcode=op, inputs=[x, y], output=out) for op, x, y, out in ops]
        code.append(dict(opcode="CBRANCH", inputs=["dest", "flag"]))
        pcode[label] = PcodeDeobfuscator.detect_opaque_predicates(code)["opaque_predicates_count"]
    return dict(reference=expected, bintra=detected, synthetic_pcode=pcode,
                tp=sum(x is not None and x == y for x, y in zip(expected, detected)),
                fn=sum(x is not None and y is None for x, y in zip(expected, detected)),
                fp=sum(x is None and y is not None for x, y in zip(expected, detected)),
                wrong_direction=sum(x is not None and y is not None and x != y for x, y in zip(expected, detected)))


def run():
    blob = PE.read_bytes()
    sections = ref.sections(blob)
    full, tf = call("inspect_binary")
    narrow, tn = call("inspect_binary", fields=["file_size", "sha256"])
    compact, tc = call("inspect_binary", compact=True)
    normal, ts = call("sensory_audit")
    slim, tt = call("sensory_audit", summary_only=True)
    meta = ref.metadata(PE)
    assert narrow == meta and all(full[k] == compact[k] == v for k, v in meta.items())
    def smell(report):
        return report["senses"]["exploratory_smell"]["telemetry"]
    assert smell(normal) == smell(slim)
    report = dict(encoding=ENC.name, response_only=True, metadata_equal=True,
                  tokens=dict(inspect_full=tf, inspect_compact=tc, inspect_fields=tn,
                              python_metadata=tokens(meta), sensory_full=ts, sensory_summary=tt,
                              hex_whole=tokens(blob.hex())), smell=smell(normal))
    reported = [[s["name"], s["raw_offset"], s["raw_size"]] for s in full["sections"]]
    assert reported == sections
    report["sections"] = reported
    code = blob[512:1024]
    report["branches"] = branch_report(code)
    report["entropy"] = []
    for i in range(1024, len(blob), 4096):
        block = blob[i:i+4096]
        reference = ref.entropy(block)
        observed = Inspector.compute_shannon_entropy(block)
        raw = SensoryCortex.evaluate_all_senses(code_hex=block.hex(), include_deobfuscation=False,
                                                include_hybrid_scan=False)
        assert abs(reference-observed) < 1e-9
        report["entropy"].append(dict(offset=i, bits=round(observed, 6),
                                      high_entropy=smell(raw)["high_entropy"],
                                      distribution=smell(raw)["distribution"],
                                      scent=smell(raw)["packed_or_encrypted_scent"]))
    report["boundary"] = {}
    for name in ("stages.bin", "adjacent.bin"):
        path = ROOT/name
        assert path.read_bytes()[:1024] == blob[:1024]
        assert sorted(path.read_bytes()[1024:]) == sorted(blob[1024:])
        variants = {}
        for mode, params in [("default", {}), ("compact", {"compact": True}),
                             ("limit3", {"summary_only": True, "max_list_items": 3}),
                             ("section", {"offset": sections[0][1], "length": sections[0][2]})]:
            data, count = call("deobfuscate_binary", path, **params)
            outside = sum(x["offset"] >= 512 for x in data["predicates"])
            variants[mode] = dict(tokens=count, analyzed=data["total_bytes_analyzed"],
                                  reported=data["opaque_predicates_detected"],
                                  returned=len(data["predicates"]), outside_code_returned=outside)
        report["boundary"][name] = variants
    maps = {path.name: path.read_bytes() for path in sorted(ROOT.glob("map_*.bin"))}
    report["maps"] = {k: map_scan(ROOT/k, v) for k, v in maps.items()}
    base = ref.grid(maps["map_le.bin"])
    assert base["cells"] == ref.grid(maps["map_be.bin"])["cells"]
    changes = ref.changes(base, ref.grid(maps["map_delta.bin"]))
    report["reference_changes"] = changes
    report["tokens"]["reference_delta"] = tokens(changes)
    report["tokens"]["reference_section_answers"] = tokens(report["branches"]["reference"])
    report["tokens"]["bintra_section_answers"] = tokens(report["branches"]["bintra"])
    report["tokens"]["adjacent_hex_whole"] = tokens((ROOT/"adjacent.bin").read_bytes().hex())
    report["warm_map_ms"] = {}
    for name, source in maps.items():
        if name == "map_cut.bin":
            continue
        def guided():
            dump = SERVER.dispatch_tool("bintra_dump_bytes", dict(
                file_path=str(ROOT/name), offset=base["offset"]-64, length=576))
            return ref.grid(bytes.fromhex(dump["hex"]))
        # Same operation and same known location, no JSON or tokenizer cost.
        start = base["offset"]-64
        def direct():
            with (ROOT/name).open("rb") as f:
                f.seek(start)
                return ref.grid(f.read(576))
        assert direct() == guided()
        report["warm_map_ms"][name] = bench(direct, guided)
    response = SERVER.handle_tools_call({"name": "bintra_binary_diff", "arguments": {
        "baseline_path": str(MAP), "target_path": str(ROOT/"map_delta.bin")}})
    diff = json.loads(response["content"][0]["text"])
    report["map_diff"] = diff
    report["tokens"]["native_map_diff"] = tokens(response["content"][0]["text"])
    assert len(diff["maps"]) == 1
    assert [[x["x"], x["y"], x["delta"]] for x in diff["maps"][0]["cells"]] == changes
    assert report["branches"]["reference"] == report["branches"]["bintra"]
    assert report["branches"]["synthetic_pcode"] == dict(quadratic=1, xor_same=1, xor_different=0)
    for results in report["boundary"].values():
        assert results["default"]["analyzed"] == 512
        assert results["default"]["outside_code_returned"] == 0
        assert results["default"]["reported"] == 9
        assert results["default"]["tokens"] < 1024
    assert all(r["scent"] is None for r in report["entropy"])
    repeated, cost = call("deobfuscate_binary", None, code_hex="31c07401"*1024)
    report["repeated"] = dict(count=repeated["opaque_predicates_detected"],
                              groups=repeated["predicate_groups"], tokens=cost)
    assert report["repeated"]["count"] == 1024 and report["repeated"]["groups"] == 1 and cost < 512
    report["warm_median_11"] = {
        "metadata": bench(lambda: ref.metadata(PE), lambda: Inspector.inspect(str(PE), fields=["file_size", "sha256"])),
        "entropy_33KiB": bench(lambda: ref.entropy(blob), lambda: Inspector.compute_shannon_entropy(blob)),
        "branches_16": bench(lambda: ref.branches(code), lambda: [
            Detector.analyze_opaque_predicates(code[i:i+32], True) for i in range(0, 512, 32)]),
    }
    # Only now open the answer key for scoring.
    truth = json.loads((ROOT/"truth.json").read_text(encoding="utf8"))
    assert all(ref.metadata(ROOT/k)["sha256"] == v for k, v in truth["sha256"].items())
    assert truth["sections"] == sections and truth["delta_xy"] == changes
    assert report["branches"]["reference"] == [r["taken"] for r in truth["branches"]]
    assert not report["maps"]["map_cut.bin"]["reference_grid"]
    for key, order in (("map_le.bin", "<"), ("map_be.bin", ">"), ("map_delta.bin", "<")):
        assert report["maps"][key]["reference_grid"] == [truth["grid_offset"], order, 256]
    for name, row in zip(truth["blocks"], report["entropy"]):
        row["label"] = name
    report["verified_fixture_hashes"] = len(truth["sha256"])
    render(ROOT, base, ref.grid(maps["map_delta.bin"]))
    (ROOT/"results.json").write_text(json.dumps(report, indent=2)+"\n", encoding="utf8")


if __name__ == "__main__":
    run()
