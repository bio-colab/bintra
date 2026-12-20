"""Static predictions for a small, straight-line Int32 console expression.

No assembly loading, process launch, user-defined calls, branches or locals.
Only a fully recognized entry point can produce a prediction.
"""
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

    def member(call):
        _require(call >> 24 == 10)
        parent, method, sig = struct.unpack_from("<HHH", tables, row(10, call & 0xffffff))
        _require(parent & 7 == 1)  # MemberRefParent must be TypeRef.
        scope, typ, namespace = struct.unpack_from("<HHH", tables, row(1, parent >> 3))
        _require(scope & 3 == 2 and name(namespace) == b"System")
        ref = row(35, scope >> 2)
        key, assembly, culture = struct.unpack_from("<HHH", tables, ref + 12)
        _require(name(assembly) == b"mscorlib" and not culture and signature(key) == bytes.fromhex("b77a5c561934e089"))
        return name(typ), name(method), signature(sig)

    for rid in range(1, rows[6] + 1):
        _require(name(struct.unpack_from("<H", tables, row(6, rid) + 8)[0]) != b".cctor")
    rva, impl, attrs, _, sig = struct.unpack_from("<IHHHH", tables, row(6, token & 0xffffff))
    _require(impl == 0 and attrs & 0x10 and not attrs & 0x2400 and signature(sig) == b"\x00\x01\x01\x1d\x0e")
    # Tiny method bodies have no extra sections or local variable signatures.
    head = _region(data, layout, rva, 1)[0]
    _require(head & 3 == 2)
    return _region(data, layout, rva, 1 + (head >> 2))[1:], member


_OPS = {0x58: operator.add, 0x59: operator.sub, 0x5a: operator.mul}


def _int32(x):
    return ((x + 0x80000000) & 0xffffffff) - 0x80000000


def _predict(code, member, values):
    """Recognize a single WriteLine expression over Parse(args[0]) and constants."""
    stack = []
    i = 0
    output = None
    used_input = False
    while i < len(code):
        op = code[i]
        i += 1
        if op == 0:  # nop
            continue
        if op == 0x2a:  # ret
            _require(i == len(code) and not stack and used_input and output is not None)
            return output
        _require(output is None)
        if op == 0x02:  # ldarg.0, ldc.i4.0, ldelem.ref, call Int32.Parse(string)
            _require(len(stack) <= 6 and code[i:i+3] == b"\x16\x9a\x28")
            _require(member(struct.unpack_from("<I", code, i+3)[0]) == (b"Int32", b"Parse", b"\x00\x01\x08\x0e"))
            i += 7
            stack.append(values)
            used_input = True
        elif 0x15 <= op <= 0x20:
            value = op - 0x16
            if op >= 0x1f:
                value = struct.unpack_from("<b" if op == 0x1f else "<i", code, i)[0]
                i += 1 if op == 0x1f else 4
            stack.append([value] * len(values))
        elif op in _OPS:
            _require(len(stack) >= 2)
            right, left = stack.pop(), stack.pop()
            stack.append([_int32(_OPS[op](a, b)) for a, b in zip(left, right)])
        elif op == 0x65:  # neg
            _require(stack)
            stack[-1] = [_int32(-x) for x in stack[-1]]
        elif op == 0x26:  # pop, e.g. optimized Parse(args[0]) * 0
            _require(stack)
            stack.pop()
        elif op == 0x28:
            _require(len(stack) == 1)
            _require(member(struct.unpack_from("<I", code, i)[0]) == (b"Console", b"WriteLine", b"\x00\x01\x01\x08"))
            i += 4
            output = stack.pop()
        else:
            raise ValueError("unsupported_expression")
        _require(len(stack) <= 8)
    raise ValueError("missing_return")


def compare_expressions(images, inputs):
    validate_inputs(inputs)
    result = {"method": "static_cil_int32", "inputs": inputs, "executed": False}
    outputs = []
    for data, layout, expected_hash in images:
        if hashlib.sha256(data).hexdigest() != expected_hash:
            return {**result, "status": "input_changed"}
        try:
            code, member = _entry(data, layout)
            outputs.append(_predict(code, member, inputs))
        except (ValueError, IndexError, struct.error):
            return {**result, "status": "unsupported"}
    different = [x for x, a, b in zip(inputs, *outputs) if a != b]
    return {**result, "status": "predicted", "outputs": outputs, "different_inputs": different}
