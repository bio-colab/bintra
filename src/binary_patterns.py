"""Local structural observations for binary inspection. No model or network calls."""
import re
from collections import Counter

import numpy as np


def distribution(data):
    """Order-aware diagnostics alongside the order-insensitive byte histogram."""
    sample = data[:262144]
    values = np.frombuffer(sample, dtype=np.uint8)
    period = None
    if len(sample) >= 8:
        # Check up to 1024 possible periods with at least four repeats.
        for step in range(1, min(1024, len(sample)//4) + 1):
            if sample[step:step+8] == sample[:8] and sample.startswith(sample[step:], 0):
                period = step
                break
    return dict(sample_bytes=len(sample), period_bytes=period,
                nondecreasing=bool(np.all(values[1:] >= values[:-1])) if len(sample) > 1 else None,
                distinct_bytes=int(np.count_nonzero(np.bincount(values, minlength=256))))


def executable_window(info, size, offset, length):
    """Resolve an unambiguous file-backed PE code interval."""
    if info.get("format") != "PE":
        return (0 if offset is None else offset), min(length, 65536)
    sections = info.get("sections", [])
    intervals = []
    for s in sections:
        start, raw = s["raw_offset"], s["raw_size"]
        if s.get("is_executable") and start > 0 and raw > 0:
            end = min(size, start + min(raw, s.get("virtual_size") or raw))
            if end > start:
                intervals.append((start, end))
    if offset is None:
        entry = info.get("entry_point_file_offset")
        entry = int(str(entry), 0) if entry else None
        offset = entry if entry is not None and any(a <= entry < b for a, b in intervals) else (
            intervals[0][0] if intervals else None)
    selected = [(a, b) for a, b in intervals if offset is not None and a <= offset < b]
    if len(selected) != 1:
        raise ValueError("No unique executable section at requested offset")
    end = selected[0][1]
    for s in sections:
        start = s["raw_offset"]
        if not s["raw_size"]:
            continue
        if not s.get("is_executable") and start <= offset < start + s["raw_size"]:
            raise ValueError("Ambiguous PE section overlap")
        if offset < start < end:
            end = start
    return offset, min(length, end-offset, 65536)


def parity_branches(instructions):
    """Prove the low bit of a straight-line register expression from one input."""
    results = []
    # Each pair is the low bit for an even input and an odd input respectively.
    aliases = {"eax": "al", "ebx": "bl", "ecx": "cl", "edx": "dl",
               "esi": "sil", "edi": "dil", "ebp": "bpl", "esp": "spl"}
    aliases.update({f"r{i}d": f"r{i}b" for i in range(8, 16)})
    for i, first in enumerate(instructions):
        if first.mnemonic not in ("mov", "lea"):
            continue
        args = first.op_str.split(", ")
        if len(args) != 2 or args[0] not in aliases:
            continue
        dst, src = args
        if first.mnemonic == "lea":
            match = re.fullmatch(r"\[([er][abcd]x|[er][sd]i) [+-] 1\]", src)
            if not match:
                continue
            src = "e" + match[1][1:]
        if src not in aliases or src == dst:
            continue
        state = {src: (0, 1), dst: (1, 0) if first.mnemonic == "lea" else (0, 1)}
        multiplied = False
        end = first.address + first.size
        for j in range(i+1, min(i+8, len(instructions)-1)):
            ins = instructions[j]
            if ins.address != end:
                break
            end += ins.size
            args = ins.op_str.split(", ")
            if len(args) != 2:
                break
            left, right = args
            if ins.mnemonic in ("test", "and"):
                jump = instructions[j+1]
                if (not multiplied or left not in (dst, aliases[dst]) or right != "1"
                        or jump.address != end or jump.mnemonic not in ("je", "jne")
                        or state[dst][0] != state[dst][1]):
                    break
                bit = state[dst][0]
                taken = (jump.mnemonic == "je") == (bit == 0)
                results.append(dict(type="OPAQUE_PREDICATE_ALWAYS_" + str(taken).upper(),
                                    offset=first.address, length=end+jump.size-first.address,
                                    jump_type=jump.mnemonic.upper(), target_rel_offset=jump.op_str,
                                    proof="low_bit_both_input_parities", low_bit=bit, scope="local_sequence"))
                break
            if ins.mnemonic not in ("imul", "add", "sub") or left not in state:
                break
            if right in state:
                rhs = state[right]
            elif re.fullmatch(r"-?(?:0x[0-9a-f]+|[0-9]+)", right):
                rhs = (int(right, 0) & 1,) * 2
            else:
                break
            if ins.mnemonic == "imul":
                multiplied = True
                state[left] = tuple(a*b for a, b in zip(state[left], rhs))
            else:
                state[left] = tuple(a ^ b for a, b in zip(state[left], rhs))
    return results


def summarize_predicates(rows):
    """Group repeated local evidence before serialization and keep counts exact."""
    counts = Counter((r["type"], r.get("zeroing_instruction", r.get("proof")), r["jump_type"],
                      r.get("low_bit")) for r in rows)
    if len(rows) <= 12:
        return rows, {}
    examples = {}
    for r in rows:
        key = (r["type"], r.get("zeroing_instruction", r.get("proof")), r["jump_type"], r.get("low_bit"))
        if key not in examples and len(examples) < 12:
            examples[key] = dict(r, occurrences=counts[key])
    return list(examples.values()), dict(predicates_grouped=True, predicate_groups=len(counts),
                                         groups_omitted=len(counts)-len(examples),
                                         predicate_details_omitted=len(rows)-len(examples))


MAP_BYTES = 1024 * 1024


def _ramps(words):
    # A run of k equal positive increments describes k+1 axis values.
    delta = np.diff(words.astype(np.int32))
    boundaries = np.flatnonzero(np.diff(delta, prepend=0, append=0))
    starts, ends = boundaries[:-1], boundaries[1:]
    if not len(starts):
        return {}
    valid = (ends-starts >= 5) & (ends-starts < 64) & (delta[starts] > 0)
    return {int(a): int(b)+1 for a, b in zip(starts[valid], ends[valid])}


def map_candidates(data, *, incomplete_prefix=False):
    """Find adjacent evenly-spaced axes and a mostly monotonic 16-bit grid."""
    results, short = [], []
    checked = 0
    for endian in ("<", ">"):
        words = np.frombuffer(data, dtype=endian+"u2", count=len(data)//2)
        runs = _ramps(words)
        consumed = 0
        for start, split in runs.items():
            if start < consumed or split not in runs:
                continue
            checked += 1
            if checked > 256 or len(results) >= 8:
                return dict(candidates=results, incomplete=short, truncated=True)
            first = runs[split]
            width, height = split-start, first-split
            stop = first + width*height
            if stop > len(words):
                consumed = stop
                if len(short) < 4:
                    short.append(dict(offset=first*2, required_end=stop*2, byte_order=endian,
                                      reason="scan_limit" if incomplete_prefix else "incomplete_grid"))
                continue
            cells = words[first:stop].astype(np.int32).reshape(height, width)
            slopes = [np.diff(cells, axis=axis) for axis in (0, 1)]
            scores = [max(float((d > 0).mean()), float((d < 0).mean())) for d in slopes]
            if min(scores) < .85:
                continue
            consumed = stop
            results.append(dict(offset=first*2, axes_offset=start*2, shape=[height, width],
                                byte_order=endian, element="uint16", confidence_basis="regular_axes_monotone_grid",
                                x_axis=words[start:split].tolist(), y_axis=words[split:first].tolist(),
                                min_value=int(cells.min()), max_value=int(cells.max()),
                                monotonic_fraction=[round(v, 4) for v in scores]))
    return dict(candidates=results, incomplete=short, truncated=incomplete_prefix)


def raw_profile(data, size):
    return dict(distribution=distribution(data), map_scan_bytes=len(data),
                maps=map_candidates(data, incomplete_prefix=len(data) < size))


def _cell_changes(left, right):
    a, b = map_candidates(left), map_candidates(right)
    results = []
    for src in a["candidates"]:
        def same_axes(dst):
            return all(src[k] == dst[k] for k in ("x_axis", "y_axis"))
        matches = [dst for dst in b["candidates"] if same_axes(dst)]
        if len(matches) != 1 or sum(same_axes(x) for x in a["candidates"]) != 1:
            continue
        dst = matches[0]
        height, width = src["shape"]
        x, y = [np.frombuffer(data, dtype=m["byte_order"]+"u2", count=width*height, offset=m["offset"])
                for data, m in ((left, src), (right, dst))]
        changed = np.flatnonzero(x != y)
        results.append(dict(baseline_offset=src["offset"], target_offset=dst["offset"],
                            changed_count=len(changed), truncated=len(changed) > 32,
                            cells=[dict(x=int(i)%width, y=int(i)//width, delta=int(y[i])-int(x[i]))
                                   for i in changed[:32]]))
    return results, a["truncated"] or b["truncated"]


def raw_diff(path_a, path_b):
    """Positional diff. Stream file bytes, retain only bounded examples."""
    from security import ExecutionGuard, Capability
    from security._win32 import open_read
    for path in (path_a, path_b):
        ExecutionGuard.request_access(component="binary_diff", operation="read_raw",
                                      target=path, capability=Capability.FILE_READ, access_mode="READ")
    count, offset, examples = 0, 0, []
    with open_read(path_a) as left, open_read(path_b) as right:
        while True:
            a, b = left.read(MAP_BYTES), right.read(MAP_BYTES)
            if not offset:
                maps, truncated = _cell_changes(a, b)
                map_window = max(len(a), len(b))
            if not a and not b:
                break
            common = min(len(a), len(b))
            different = np.frombuffer(a, "u1", count=common) != np.frombuffer(b, "u1", count=common)
            count += int(different.sum()) + abs(len(a)-len(b))
            if len(examples) < 32:
                examples.extend(offset+int(i) for i in np.flatnonzero(different)[:32-len(examples)])
                examples.extend(range(offset+common, offset+min(max(len(a), len(b)), common+32-len(examples))))
            offset += max(len(a), len(b))
    # Semantic delta: strings added/removed by name (feature-copy and
    # version-diff evidence), bounded to the first MiB of each file.
    semantic = {}
    try:
        from embedded_data_audit import extract_strings
        def _strs(path):
            with open_read(path) as fh:
                return {x["text"] for x in
                        extract_strings(fh.read(1024 * 1024), cap=100000)["strings"]}
        a_strs, b_strs = _strs(path_a), _strs(path_b)
        semantic = {"strings_added": sorted(b_strs - a_strs)[:128],
                    "strings_removed": sorted(a_strs - b_strs)[:128],
                    "strings_added_count": len(b_strs - a_strs),
                    "strings_removed_count": len(a_strs - b_strs)}
    except Exception as exc:  # declared, never silent
        semantic = {"error": str(exc)}
    return dict(status="ok", diff_mode="RAW_POSITIONAL", identical_bytes=count == 0,
                changed_bytes=count, offset_sample=examples, offsets_omitted=count-len(examples),
                semantic_delta=semantic,
                maps=maps, map_scan_bytes=map_window, map_scan_truncated=truncated or offset > MAP_BYTES)


def pcode_parity(ops):
    """Match a local, single-assignment parity expression. Never mark a block dead."""
    def constant(node):
        if isinstance(node, dict):
            if node.get("kind") not in ("constant", "const"):
                return None
            node = node.get("value", node.get("offset"))
        try:
            return int(str(node), 0)
        except ValueError:
            return None

    def storage(node):
        if isinstance(node, str):
            return node if node and constant(node) is None else None
        if not isinstance(node, dict):
            return None
        kind = node.get("kind")
        if kind == "unique":
            key = node.get("unique_id", node.get("offset"))
        elif kind == "register":
            key = node.get("name")
        else:
            return None
        return (kind, key) if key is not None else None

    def related(op, use):
        output = op.get("output")
        if storage(output) is None or storage(output) != storage(use):
            return False
        if isinstance(use, str):
            return True
        if use.get("is_input") or output.get("size") != use.get("size"):
            return False
        return all(use.get(k) is None or use[k] == op.get(field) for k, field in
                   (("def_id", "op_id"), ("def_seq", "seq"), ("def_addr", "address")))

    for i in range(len(ops)-4):
        sequence = ops[i:i+5]
        mul, add, mask, equal, branch = sequence
        if [op.get("opcode") for op in sequence] not in (
                ["INT_MULT", how, "INT_AND", "INT_EQUAL", "CBRANCH"] for how in ("INT_ADD", "INT_SUB")):
            continue
        if any(op.get("block_id") != mul.get("block_id") or len(op.get("inputs", [])) != 2
               for op in sequence):
            continue
        x, y = mul["inputs"]
        if not storage(x) or x != y or add["inputs"][1] != x or storage(mul.get("output")) == storage(x):
            continue
        if constant(mask["inputs"][1]) != 1 or constant(equal["inputs"][1]) != 0:
            continue
        if not all(related(op, use) for op, use in zip(sequence, (
                add["inputs"][0], mask["inputs"][0], equal["inputs"][0], branch["inputs"][1]))):
            continue
        yield dict(predicate_type="INTEGER_PARITY", generator_index=i, cbranch_index=i+4,
                   guaranteed_condition="ALWAYS_TRUE", scope="local_condition_only",
                   algebraic_proof="The product of two consecutive integers has low bit zero.",
                   block_unreachable_established=False)
