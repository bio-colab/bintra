"""Bounded static Int32 predictions. Never load or launch the input assembly."""
import math
import hashlib
import operator
import struct

from .managed_dependencies import metadata_tables


def validate_inputs(values):
    if not isinstance(values, list) or not 1 <= len(values) <= 64 or any(
        type(x) is not int or not -(1 << 31) <= x < (1 << 31) for x in values
    ):
        raise ValueError("integer_inputs requires 1 to 64 signed Int32 values")


def _require(condition):
    if not condition:
        raise ValueError("unsupported_entry_point")


def _region(data, layout, rva, length):
    matches = [s for s in layout["sections"] if 0 <= rva - s["virtual_address"]
               <= min(s["raw_size"], s["virtual_size"]) - length]
    _require(len(matches) == 1)
    section = matches[0]
    offset = section["raw_offset"] + rva - section["virtual_address"]
    _require(offset + length <= len(data))
    return data[offset:offset + length]


def _entry(data, layout):
    cli, size = layout["data_directories"][14]
    _require(cli and size >= 72)
    header = _region(data, layout, cli, 72)
    meta, length, flags, token = struct.unpack_from("<4I", header, 8)
    _require(flags & 1 and not flags & 0x10 and token >> 24 == 6 and 20 <= length <= 4 * 1024 * 1024)
    tables, strings, blobs, rows, sizes, offsets, s, b = metadata_tables(_region(data, layout, meta, length))
    _require(blobs is not None and s == b == 2 and max(rows) < 2048 and rows[6] <= 256)

    def row(table, rid):
        _require(1 <= rid <= rows[table])
        return offsets[table] + (rid - 1) * sizes[table]

    def name(index):
        return strings[index:strings.index(b"\0", index, index + 256)]

    def signature(index):
        # All accepted signatures and public key tokens have a one-byte length.
        n = blobs[index]
        _require(0 < n < 128 and index + 1 + n <= len(blobs))
        return bytes(blobs[index + 1:index + 1 + n])

    def type_ref(rid):
        scope, typ, ns = struct.unpack_from("<HHH", tables, row(1, rid))
        _require(scope & 3 == 2)
        key, assembly, culture = struct.unpack_from("<HHH", tables, row(35, scope >> 2) + 12)
        _require(name(assembly) == b"mscorlib" and not culture and signature(key) == bytes.fromhex("b77a5c561934e089"))
        return name(ns), name(typ)

    def initializer(field):
        _require(field >> 24 == 4)
        rid = field & 0xffffff
        flags, _, sig = struct.unpack_from("<HHH", tables, row(4, rid))
        desc = signature(sig)
        _require(flags & 0x110 == 0x110 and len(desc) == 3 and desc[:2] == b"\x06\x11" and not desc[2] & 3)
        _require(1 <= desc[2] >> 2 <= rows[2])
        layouts = [struct.unpack_from("<HIH", tables, row(15, i)) for i in range(1, rows[15]+1)]
        sizes = [n for _, n, parent in layouts if parent == desc[2] >> 2]
        entries = [struct.unpack_from("<IH", tables, row(29, i)) for i in range(1, rows[29]+1)]
        addresses = [addr for addr, owner in entries if owner == rid]
        _require(len(addresses) == len(sizes) == 1 and 0 < sizes[0] <= 16384 and not sizes[0] % 4)
        return _region(data, layout, addresses[0], sizes[0])

    def member(call):
        if call >> 24 == 1:
            _require(type_ref(call & 0xffffff) == (b"System", b"Int32"))
            return "i4"
        if call >> 24 == 4:
            return initializer(call)
        _require(call >> 24 == 10)
        parent, method, sig = struct.unpack_from("<HHH", tables, row(10, call & 0xffffff))
        method, sig = name(method), signature(sig)
        if parent & 7 == 4:
            index, = struct.unpack_from("<H", tables, row(27, parent >> 3))
            _require(signature(index) == MATRIX)
            return b"Int32[,]", method, sig
        _require(parent & 7 == 1)
        ns, typ = type_ref(parent >> 3)
        if (ns, typ) == (b"System.Runtime.CompilerServices", b"RuntimeHelpers"):
            _require(method == b"InitializeArray" and len(sig) == 7 and sig[:4] == b"\0\2\1\x12"
                     and sig[5] == 0x11 and sig[4] & 3 == sig[6] & 3 == 1)
            _require(type_ref(sig[4] >> 2) == (b"System", b"Array"))
            _require(type_ref(sig[6] >> 2) == (b"System", b"RuntimeFieldHandle"))
            return "initialize"
        _require(ns == b"System")
        return typ, method, sig

    for rid in range(1, rows[6]+1):
        _require(name(struct.unpack_from("<H", tables, row(6, rid) + 8)[0]) != b".cctor")
    rva, impl, attrs, _, sig = struct.unpack_from("<IHHHH", tables, row(6, token & 0xffffff))
    _require(impl == 0 and attrs & 0x10 and not attrs & 0x2400 and signature(sig) == b"\x00\x01\x01\x1d\x0e")
    head = _region(data, layout, rva, 1)[0]
    locals_ = []
    if head & 3 == 2:
        offset, length, depth = 1, head >> 2, 8
    else:
        flags, depth, length, token = struct.unpack("<HHII", _region(data, layout, rva, 12))
        _require(flags in (0x3013, 0x3003) and 0 < depth <= 64 and length <= 4096)
        offset = 12
        if token:
            _require(flags & 16 and token >> 24 == 17)
            desc = signature(struct.unpack_from("<H", tables, row(17, token & 0xffffff))[0])
            _require(desc[0] == 7 and desc[1] <= 32)
            cur = 2
            for _ in range(desc[1]):
                kind = next((k for k in (INT, VECTOR, MATRIX) if desc.startswith(k, cur)), None)
                _require(kind)
                locals_.append(kind)
                cur += len(kind)
            _require(cur == len(desc))
    return _region(data, layout, rva, offset+length)[offset:], member, locals_, depth


INT, VECTOR, MATRIX = b"\x08", b"\x1d\x08", bytes.fromhex("14080200020000")
PARSE = (b"Int32", b"Parse", b"\x00\x01\x08\x0e")
WRITE = (b"Console", b"WriteLine", b"\x00\x01\x01\x08")
MATRIX_METHODS = {
    (b"Int32[,]", b".ctor", bytes.fromhex("2002010808")): "new2",
    (b"Int32[,]", b"Get", bytes.fromhex("2002080808")): "get2",
    (b"Int32[,]", b"Set", bytes.fromhex("200301080808")): "set2",
    (b"Int32[,]", b"Address", bytes.fromhex("200210080808")): "address",
}


def _int32(x):
    return ((x + 0x80000000) & 0xffffffff) - 0x80000000


def _div(a, b):
    _require(b and (a, b) != (-2147483648, -1))
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


_OPS = {0x58: operator.add, 0x59: operator.sub, 0x5a: operator.mul, 0x5b: _div,
        0x5d: lambda a, b: a - _div(a, b)*b, 0x5f: operator.and_, 0x60: operator.or_,
        0x61: operator.xor, 0x62: lambda a, b: a << (b & 31), 0x63: lambda a, b: a >> (b & 31),
        0x64: lambda a, b: (a & 0xffffffff) >> (b & 31)}
_TESTS = {0x2e: operator.eq, 0x2f: operator.ge, 0x30: operator.gt,
          0x31: operator.le, 0x32: operator.lt, 0x33: operator.ne}


def _decode(code, member, local_types):
    """Check every instruction and branch target, including paths not taken."""
    ops = {}
    i = 0
    while i < len(code):
        pc, op, arg = i, code[i], None
        i += 1
        if op == 2:
            _require(code[i:i+3] == b"\x16\x9a\x28" and member(struct.unpack_from("<I", code, i+3)[0]) == PARSE)
            i += 7
        elif 6 <= op <= 13 or op in (17, 19):
            if op in (17, 19):
                arg = code[i]
                i += 1
            else:
                arg, op = (op-6) % 4, 17 if op < 10 else 19
            _require(arg < len(local_types))
        elif 0x15 <= op <= 0x20:
            arg = op - 0x16
            if op >= 0x1f:
                arg, = struct.unpack_from("<b" if op == 0x1f else "<i", code, i)
                i += 1 if op == 0x1f else 4
            op = "constant"
        elif 0x2b <= op <= 0x33 or 0x38 <= op <= 0x40:
            wide = op >= 0x38
            delta, = struct.unpack_from("<i" if wide else "<b", code, i)
            i += 4 if wide else 1
            op -= 13 if wide else 0
            arg = i + delta
            _require(delta != 0)
        elif op in (0x28, 0x73, 0x71, 0x81, 0x8d, 0xd0):
            token, = struct.unpack_from("<I", code, i)
            i += 4
            ref = member(token)
            if op == 0xd0:
                _require(token >> 24 == 4 and isinstance(ref, bytes))
                arg = ref
            elif op in (0x71, 0x81, 0x8d):
                _require(ref == "i4")
            elif op == 0x73:
                _require(MATRIX_METHODS.get(ref) == "new2")
                op = "new2"
            elif ref == WRITE:
                op = "write"
            elif ref == "initialize":
                op = "initialize"
            else:
                op = MATRIX_METHODS.get(ref)
                _require(op in ("get2", "set2", "address"))
        elif op not in _OPS:
            _require(op in (0, 0x25, 0x26, 0x2a, 0x65, 0x66, 0x94, 0x9e))
        ops[pc] = op, arg, i
    for op, arg, _ in ops.values():
        if type(op) is int and 0x2b <= op <= 0x33:
            _require(arg in ops)
    _require(ops and op == 0x2a)
    return ops


class _Array:
    def __init__(self, shape):
        self.shape = shape
        self.data = [0] * math.prod(shape)

    def index(self, indices):
        _require(len(indices) == len(self.shape))
        offset = 0
        for n, i in zip(self.shape, indices):
            _require(0 <= i < n)
            offset = offset*n + i
        return offset


def _evaluate(ops, x, local_types, depth):
    stack = []
    locals_ = [0 if k == INT else None for k in local_types]
    pc = allocated = 0
    output = None
    used = False

    def pop(kind=int):
        value = stack.pop()
        _require(type(value) is kind)
        return value

    for _ in range(16384):
        _require(pc in ops)
        op, arg, pc = ops[pc]
        _require(output is None or op in (0, 0x2a))
        if op == 0x2a:
            _require(not stack and used and output is not None)
            return output
        if op == 2:
            used = True
            stack.append(x)
        elif op == "constant":
            stack.append(arg)
        elif op == 17:
            _require(locals_[arg] is not None)
            stack.append(locals_[arg])
        elif op == 19:
            if local_types[arg] == INT:
                locals_[arg] = pop()
            else:
                array = pop(_Array)
                _require(len(array.shape) == (1 if local_types[arg] == VECTOR else 2))
                locals_[arg] = array
        elif op == 0x25:
            stack.append(stack[-1])
        elif op == 0x26:
            stack.pop()
        elif op in _OPS:
            b, a = pop(), pop()
            stack.append(_int32(_OPS[op](a, b)))
        elif op in (0x65, 0x66):
            stack.append(_int32(-pop() if op == 0x65 else ~pop()))
        elif op in _TESTS:
            b, a = pop(), pop()
            if _TESTS[op](a, b):
                pc = arg
        elif op == 0x2b:
            pc = arg
        elif op in (0x2c, 0x2d):
            if bool(pop()) == (op == 0x2d):
                pc = arg
        elif op in (0x8d, "new2"):
            shape = (pop(),) if op == 0x8d else (pop(), pop())[::-1]
            _require(all(0 <= n <= 4096 for n in shape))
            allocated += 1 + math.prod(shape)
            _require(allocated <= 16384)
            stack.append(_Array(shape))
        elif op == 0xd0:
            stack.append(arg)
        elif op == "initialize":
            blob, a = pop(bytes), pop(_Array)
            allocated += len(a.data)
            _require(allocated <= 16384 and len(blob) == 4*len(a.data))
            a.data[:] = struct.unpack("<%di" % len(a.data), blob)
        elif op in (0x94, 0x9e, "get2", "set2", "address"):
            store = op in (0x9e, "set2")
            if store:
                value = pop()
            indices = (pop(),) if op in (0x94, 0x9e) else (pop(), pop())[::-1]
            a = pop(_Array)
            idx = a.index(indices)
            if store:
                a.data[idx] = value
            else:
                stack.append((a, idx) if op == "address" else a.data[idx])
        elif op == 0x71:
            a, idx = pop(tuple)
            stack.append(a.data[idx])
        elif op == 0x81:
            value = pop()
            a, idx = pop(tuple)
            a.data[idx] = value
        elif op == "write":
            _require(len(stack) == 1)
            output = pop()
        else:
            _require(op == 0)
        _require(len(stack) <= depth)
    raise ValueError("instruction_budget")


def _predict(code, member, values, local_types=(), depth=8):
    try:
        ops = _decode(code, member, local_types)
        return [_evaluate(ops, x, local_types, depth) for x in values]
    except (IndexError, struct.error, KeyError) as exc:
        raise ValueError("invalid_expression") from exc


def compare_expressions(images, inputs):
    validate_inputs(inputs)
    _require(len(images) == 2)
    result = {"method": "static_cil_int32", "inputs": inputs, "executed": False}
    outputs = []
    for data, layout, expected_hash in images:
        if hashlib.sha256(data).hexdigest() != expected_hash:
            return {**result, "status": "input_changed"}
        try:
            code, member, locals_, depth = _entry(data, layout)
            outputs.append(_predict(code, member, inputs, locals_, depth))
        except (ValueError, IndexError, struct.error):
            return {**result, "status": "unsupported"}
    different = [x for x, a, b in zip(inputs, *outputs) if a != b]
    return {**result, "status": "predicted", "outputs": outputs, "different_inputs": different}
