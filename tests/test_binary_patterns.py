from pathlib import Path
import struct

import pytest

from binary_neural_engine import BinaryFormatInspector as B, ContinuousDeobfuscator as D, SensoryCortex
from binary_patterns import distribution, executable_window, map_candidates, pcode_parity, raw_diff
from bintra_reporting import contract
from mcp_server import BintraMcpServer
from token_telemetry import estimate_tokens


def test_padding_cannot_become_code():
    info = dict(format="PE", entry_point_file_offset="0x108",
                sections=[dict(is_executable=True, raw_offset=256, raw_size=256, virtual_size=12)])
    assert executable_window(info, 1024, None, 100) == (264, 4)
    with pytest.raises(ValueError):
        executable_window(info, 1024, 268, 10)
    info["sections"].append(dict(is_executable=False, raw_offset=264, raw_size=20))
    with pytest.raises(ValueError):
        executable_window(info, 1024, None, 10)


@pytest.mark.parametrize("source,truth", [
    ("89d00fafc201d0a8017401", True),  # edx instead of ecx
    ("89d00fafc201d0a8017501", False),
    ("89d00fafc283c20101d0a8017401", False),  # x*x + x + 1
    ("89d00fafc201d0a8027401", None),
    ("89d00fafc201d0a80185c97401", None),
    ("89d00fafc201c8a8017401", None),
    ("31c083c0017401", None),
    ("b831c07401c3", None)])
def test_holdout(source, truth):
    rows = D.analyze_opaque_predicates(bytes.fromhex(source), True)
    assert len(rows) == int(truth is not None)
    if rows:
        assert rows[0]["type"].endswith(str(truth).upper())


def test_repeat_grouping():
    report = D.deobfuscate_cfg(bytes.fromhex("31c07401")*1024, True)
    assert report["opaque_predicates_detected"] == 1024
    assert len(report["predicates"]) == 1
    assert report["predicates"][0]["occurrences"] == 1024
    assert report["dead_instruction_bytes"] is None
    assert estimate_tokens(report) < 512


def test_entropy_hint_only():
    ramp = bytes(range(256))*4
    assert distribution(ramp)["period_bytes"] == 256
    assert distribution(bytes(sorted(ramp)))["nondecreasing"]
    assert B.compute_shannon_entropy(ramp) == 8
    r = SensoryCortex.evaluate_all_senses(code_hex=ramp.hex(), include_deobfuscation=False)
    smell = r["senses"]["exploratory_smell"]["telemetry"]
    assert smell["high_entropy"] and smell["packed_or_encrypted_scent"] is None


def test_pcode_local_only():
    ops = [dict(opcode=k, inputs=[a, b], output=v) for k, a, b, v in (
        ("INT_MULT", "x", "x", "q"), ("INT_SUB", "q", "x", "r"), ("INT_AND", "r", "1", "v"),
        ("INT_EQUAL", "v", "0", "ok"), ("CBRANCH", "target", "ok", None))]
    assert len(list(pcode_parity(ops))) == 1
    ops[4]["block_id"] = 3
    assert not list(pcode_parity(ops))
    ops[4].pop("block_id")
    ops[0]["inputs"][1] = "different"
    assert not list(pcode_parity(ops))


@pytest.mark.parametrize("order", ["<", ">"])
def test_non_square_grid(order):
    x, y = list(range(820, 3220, 200)), list(range(5, 85, 10))
    cells = [1111 + 31*i + 72*j + 2*i*j for j in range(8) for i in range(12)]
    data = b"\xff"*60 + struct.pack(order+"116H", *x, *y, *cells)
    matches = map_candidates(data)["candidates"]
    assert [(g["byte_order"], g["shape"], g["offset"]) for g in matches] == [(order, [8, 12], 100)]
    assert not map_candidates(data[:-30])["candidates"]
    assert not map_candidates(bytes(4096))["candidates"]


def test_positional_diff(tmp_path):
    a, b = tmp_path/"a.raw", tmp_path/"b.raw"
    a.write_bytes(b"")
    b.write_bytes(b"data"*100)
    diff = raw_diff(str(a), str(b))
    assert diff["changed_bytes"] == 400 and diff["offsets_omitted"] == 368
    assert raw_diff(str(b), str(b))["identical_bytes"]


def test_budget_preserves_count():
    data = dict(opaque_predicates_detected=5000, predicates=[dict(detail="some repeated detail "*20)]*5000)
    for obj in [data, contract.report("bintra_deobfuscate_binary", data)]:
        out, text = BintraMcpServer._budget_binary(obj, contract.serialize(obj), False)
        assert estimate_tokens(text) <= 4096
        payload = out.get("data", out)
        assert payload["opaque_predicates_detected"] == 5000 and payload["_output_budget"]


def test_lab_scope():
    lab = Path(__file__).resolve().parents[1]/"benchmarks"/"binary_lab"
    for name in ("stages.bin", "adjacent.bin"):
        report = D.deobfuscate_file(str(lab/name))
        assert report["analysis_window_size"] == 512 and report["opaque_predicates_detected"] == 9
    delta = raw_diff(str(lab/"map_le.bin"), str(lab/"map_delta.bin"))
    assert [(x["x"], x["y"], x["delta"]) for x in delta["maps"][0]["cells"]] == [
        (3, 5, 120), (12, 9, -180), (6, 13, 140)]
