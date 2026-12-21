"""Deterministic static test data. No vehicle formats, production values or runnable loaders."""
import hashlib
import json
import random
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent
N = 16
BLOCK = 4096
SLOT = 32
# label, 32-bit arithmetic on EAX (initial value ECX), branch if zero, branch truth
CASES = [
    ("square_plus", "89c80fafc101c8a801", True, True),
    ("square_minus", "89c80fafc129c8a801", True, True),
    ("consecutive", "8d41010fafc1a801", True, True),
    ("square_plus_odd_branch", "89c80fafc101c883e001", False, False),
    ("consecutive_prev", "8d41ff0fafc1a801", False, False),
    ("square_plus_one", "89c80fafc183c001a801", True, None),
    ("square_plus_other_bit", "89c80fafc101c8a802", True, None),
    ("square_plus_updated_input", "89c80fafc183c10201c8a801", True, True),
    ("square_only", "89c80fafc1a801", False, None),
    ("xor_zero", "31c0", True, True),
    ("xor_zero_mov", "31c089ca", False, False),
    ("sub_zero", "29c0", True, True),
    ("xor_different", "31c8", True, None),
    ("xor_flags_replaced", "31c085c9", True, None),
    ("xor_in_literal", "b831c07401", True, None),
    ("xor_no_branch", "31c0", None, None),
]


def table():
    # Smooth bilinear surface in arbitrary demonstration units.
    return [1200 + 22*i + 35*j + 2*i*j for j in range(N) for i in range(N)]


def map_file(order, modified=False):
    rng = random.Random(471)
    data = bytearray(rng.randbytes(8192))
    axes = list(range(600, 5400, 300)) + list(range(10, 90, 5))
    values = table()
    if modified:
        for i, j, change in [(3, 5, 120), (12, 9, -180), (6, 13, 140)]:
            values[j*N+i] += change
    # One convincing axis pair followed by noise, and one axis without a second.
    struct.pack_into(order + "32H", data, 256, *axes)
    struct.pack_into(order + "16H", data, 6500, *axes[:16])
    struct.pack_into(order + "288H", data, 3376, *axes, *values)
    return bytes(data)


def generate():
    rng = random.Random(20261221)
    raw = rng.randbytes(BLOCK)
    blocks = [bytes(BLOCK), bytes([255])*BLOCK, bytes(range(16))*256,
              bytes(range(256))*16, bytes(sorted(raw)), raw,
              bytes(v ^ 0x55 for v in raw), bytes([0x31, 0xc0, 0x74, 0x01])*1024]
    names = ["zero", "padding", "nibble_ramp", "byte_ramp", "sorted_histogram",
             "seeded_noise", "bitwise_relabel", "data_lookalike"]
    text = bytearray()
    for _, code, jump, _ in CASES:
        seq = bytes.fromhex(code) + (b"" if jump is None else bytes([0x74 if jump else 0x75, 1, 0x90]))
        text.extend((seq+b"\xc3").ljust(SLOT, b"\x90"))
    assert len(text) == 512
    # Static PE32+ image with no entry point. Never execute the sample.
    header = bytearray(512)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 60, 0x80)
    struct.pack_into("<4sHHIIIHH", header, 128, b"PE\0\0", 0x8664, 2, 0, 0, 0, 240, 0x2022)
    opt = 152
    struct.pack_into("<H", header, opt, 0x20b)
    struct.pack_into("<II", header, opt+4, len(text), BLOCK*len(blocks))
    struct.pack_into("<IQII", header, opt+20, 4096, 0x180000000, 4096, 512)
    struct.pack_into("<II", header, opt+56, 0xA000, 512)
    struct.pack_into("<H", header, opt+68, 3)
    struct.pack_into("<I", header, opt+108, 16)
    for k, (name, size, ptr, flags) in enumerate([(b".text", 512, 512, 0x60000020),
                                                  (b".rdata", 32768, 1024, 0x40000040)]):
        struct.pack_into("<8sIIII12xI", header, 392+40*k, name, size, 4096*(k+1), size, ptr, flags)
    payload = bytes(header+text) + b"".join(blocks)
    # Same code, same byte frequencies. Rotate data so the lookalike abuts .text.
    adjacent = bytes(header+text) + b"".join(blocks[-1:] + blocks[:-1])
    files = {"stages.bin": payload, "adjacent.bin": adjacent,
             "map_le.bin": map_file("<"), "map_be.bin": map_file(">"),
             "map_delta.bin": map_file("<", True), "map_cut.bin": map_file("<")[:3600]}
    truth = dict(sections=[[".text", 512, 512], [".rdata", 1024, 32768]],
                 blocks=names, block_bytes=BLOCK, block_start=1024,
                 branches=[dict(name=name, offset=512+i*SLOT, taken=value)
                           for i, (name, _, _, value) in enumerate(CASES)],
                 axes_offset=3376, grid_offset=3440, grid_shape=[16, 16], format="uint16",
                 delta_xy=[[3, 5, 120], [12, 9, -180], [6, 13, 140]],
                 sha256={k: hashlib.sha256(v).hexdigest() for k, v in files.items()})
    for name, blob in files.items():
        (ROOT/name).write_bytes(blob)
    (ROOT/"truth.json").write_text(json.dumps(truth, indent=2)+"\n", encoding="utf8")


if __name__ == "__main__":
    generate()
