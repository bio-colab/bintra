"""Independent, deliberately narrow decoders. No BINTRA imports or answer key."""
from collections import Counter
from itertools import product
import hashlib
import math
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64


def metadata(path):
    data = path.read_bytes()
    return dict(file_size=len(data), sha256=hashlib.sha256(data).hexdigest())


def sections(data):
    pe, = struct.unpack_from("<I", data, 60)
    assert data[pe:pe+4] == b"PE\0\0"
    machine, count = struct.unpack_from("<HH", data, pe+4)
    assert machine == 0x8664
    first = pe + 24 + struct.unpack_from("<H", data, pe+20)[0]
    result = []
    for i in range(count):
        name, size, offset = struct.unpack_from("<8s8xII", data, first+i*40)
        assert offset + size <= len(data)
        result.append([name.rstrip(b"\0").decode(), offset, size])
    return result


def entropy(data):
    return math.fsum(-n/len(data) * math.log2(n/len(data)) for n in Counter(data).values())


def grid(data):
    # Prior: two positive evenly spaced 16-word axes, then a smooth uint16 surface.
    # Seek a second axis and validate the grid, not just the presence of a ramp.
    for order in ("<", ">"):
        for pos in range(0, len(data)-575, 2):
            x = struct.unpack_from(order+"16H", data, pos)
            if not 0 < x[0] < x[1] or x[2] - x[1] != x[1] - x[0]:
                continue
            y = struct.unpack_from(order+"16H", data, pos+32)
            if not all(a[0] > 0 and a[1] > a[0] and len(set(q-p for p, q in zip(a, a[1:]))) == 1
                       for a in (x, y)):
                continue
            v = struct.unpack_from(order+"256H", data, pos+64)
            if sum(v[i] > v[i-1] for i in range(256) if i % 16) < 216:
                continue
            if sum(v[i] > v[i-16] for i in range(16, 256)) < 216:
                continue
            return dict(order=order, offset=pos+64, x=x, y=y, cells=v)
    return None


def changes(base, target):
    if not base or not target or base["x"] != target["x"] or base["y"] != target["y"]:
        raise ValueError("incompatible_axes")
    return [[i % 16, i // 16, b-a] for i, (a, b) in enumerate(zip(base["cells"], target["cells"])) if a != b]


def _branch(insns, x, y):
    reg = {"eax": y, "ecx": x}
    zero = None
    for op, args in insns:
        dst = args[0]
        if op == "ret":
            return None
        if op in ("je", "jne"):
            return zero if op == "je" else not zero
        src = args[1]
        if op == "lea":
            assert src in ("[rcx + 1]", "[rcx - 1]")
            reg[dst] = (reg["ecx"] + (1 if "+" in src else -1)) & 3
            continue
        right = reg[src] if src in reg else int(src, 0)
        if op == "mov":
            reg[dst] = right & 3
            continue
        left = reg[{"al": "eax"}.get(dst, dst)]
        value = {"add": left+right, "sub": left-right, "imul": left*right,
                 "and": left & right, "test": left & right, "xor": left ^ right}[op] & 3
        # ZF is exact for test masks <=3, AND 1 and same-register zeroing.
        # For unmasked tests the sampled domain supplies both outcomes.
        zero = value == 0
        if op != "test":
            reg[dst] = value
    raise ValueError("missing return")


def branches(data):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    results = []
    for i in range(0, len(data), 32):
        ops = [(ins.mnemonic, ins.op_str.split(", ")) for ins in md.disasm(data[i:i+32], 0)]
        outcomes = {_branch(ops, x, y) for x, y in product(range(4), repeat=2)}
        results.append(outcomes.pop() if len(outcomes) == 1 else None)
    return results
