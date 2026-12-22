# -*- coding: utf-8 -*-
"""Embedded-data audit: the five gaps measured 2026-12-21.

Ground truth (bench/binary-ecu-20261221, with/without experiment): BINTRA
missed a single-byte XOR string, a 256-byte permutation S-box, the exact
high-entropy sub-region inside .rodata, and checksum validation for an
unknown calibration container. This stdlib-only module closes those four;
the fifth (algebraic opaque predicate) lives in the deobfuscator.

Every finding is evidence-labelled: exact permutation and CRC matches are
proofs; XOR strings and entropy regions are scored candidates with the
method and limits declared, never asserted as certain plaintext.
"""
from __future__ import annotations

import math
import re
import struct
import zlib
from collections import Counter
from typing import Any, Dict, List, Optional

MAX_SCAN_BYTES = 1024 * 1024
_PRINTABLE = bytes(range(0x20, 0x7F))
_WORD = re.compile(rb"[A-Za-z]{3,}")
_COMMON_TRIGRAMS = {t.encode() for t in (
    "THE AND ING ION TIO ENT ATI FOR HER TER EST ERS ALL THI HAT "
    "WIT VER HIS CON RES ARE ESS NOT ONE OUR OUT DAY GET HAS MAN "
    "OLD SEE NOW WAY WHO BOY DID ITS LET PUT SAY SHE TOO USE CAL "
    "KEY SEC RET PAS WOR TOK AUT PRI PUB DAT FIL SYS CON FIG").split()}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def entropy_regions(data: bytes, window: int = 512, step: int = 128,
                    threshold: float = 7.35) -> List[Dict[str, Any]]:
    """Sub-section high-entropy regions, boundaries refined to +-step.

    A whole-section entropy number hid a 4,096 B blob inside .rodata;
    sliding windows localize it. Boundary precision is the step size and
    is declared, not implied exact.
    """
    if len(data) < window:
        return []
    hot = []
    for off in range(0, len(data) - window + 1, step):
        if _entropy(data[off:off + window]) >= threshold:
            hot.append(off)
    if not hot:
        return []
    regions = []
    start = prev = hot[0]
    for off in hot[1:]:
        if off - prev > step * 2:
            regions.append((start, prev + window))
            start = off
        prev = off
    regions.append((start, prev + window))
    out = []
    for s, e in regions:
        # Refine edges: shrink while the edge 64 B slice is low-entropy.
        while e - s > window and _entropy(data[s:s + 256]) < threshold - 0.55:
            s += 16
        while e - s > window and _entropy(data[e - 256:e]) < threshold - 0.55:
            e -= 16
        out.append({
            "offset": s, "offset_hex": hex(s), "size": e - s,
            "entropy": round(_entropy(data[s:e]), 4),
            "boundary_precision_bytes": step,
            "evidence": "sliding-window Shannon entropy >= %.1f" % threshold,
        })
    return out


def permutation_tables(data: bytes, limit: int = 8) -> List[Dict[str, Any]]:
    """Exact 256-byte permutation (S-box) tables at any offset.

    Proof, not heuristic: a window containing each byte value exactly
    once. Adjacent shifted windows almost never also qualify; duplicates
    within 256 B of a stronger (aligned) hit are suppressed.
    """
    hits = []
    if len(data) < 256:
        return hits
    counts = Counter(data[:256])
    distinct = len(counts)
    if distinct == 256:
        hits.append(0)
    for i in range(1, len(data) - 255):
        out_b, in_b = data[i - 1], data[i + 255]
        if out_b != in_b:
            counts[out_b] -= 1
            if counts[out_b] == 0:
                distinct -= 1
            if counts[in_b] == 0:
                distinct += 1
            counts[in_b] += 1
        if distinct == 256:
            hits.append(i)
    # Prefer 16-byte-aligned offsets; suppress neighbours of a kept hit.
    kept: List[int] = []
    for off in sorted(hits, key=lambda o: (o % 16 != 0, o)):
        if all(abs(off - k) > 255 for k in kept):
            kept.append(off)
        if len(kept) >= limit:
            break
    return [{
        "offset": off, "offset_hex": hex(off), "size": 256,
        "evidence": "exact permutation of all 256 byte values",
        "confidence": "PROVEN_STRUCTURE",
    } for off in sorted(kept)]


def _xor_score(text: bytes) -> float:
    # Word-like only: mostly letters, some digits/separators, varied
    # characters. Repeated-char and symbol-heavy decodings of structured
    # data (the measured false positives) score below the gate.
    n = len(text)
    letters = sum(1 for b in text if 65 <= b <= 90 or 97 <= b <= 122)
    digits = sum(1 for b in text if 48 <= b <= 57)
    separators = sum(1 for b in text if b in b" -_./:")
    other = n - letters - digits - separators
    if other > 0 or letters < 0.65 * n:
        return 0.0
    counts = Counter(text)
    if max(counts.values()) > 0.30 * n or len(counts) < 8:
        return 0.0
    vowels = sum(1 for b in text if b in b"aeiouAEIOU")
    words = len(_WORD.findall(text))
    # English trigram evidence separates real text from word-shaped
    # gibberish decodings of structured data (measured false positives).
    upper = text.upper()
    trigrams = sum(1 for i in range(n - 2)
                   if upper[i:i + 3] in _COMMON_TRIGRAMS)
    base = (letters * 2 + digits + separators + words * 6
            + min(vowels, n // 3) + trigrams * 8) / max(n, 1)
    # Longer word-like runs are exponentially less likely by chance.
    return base * (n / 12.0) ** 0.5


def xor_strings(data: bytes, min_len: int = 12, limit: int = 8) -> List[Dict[str, Any]]:
    """Single-byte XOR encoded printable strings, scored candidates.

    For each key, translate the buffer and find printable runs; a run is
    kept only if it is word-like and not already plain under key 0.
    Multi-byte/repeating keys are out of scope and declared as such.
    """
    if len(data) < min_len:
        return []
    plain_runs = set()
    for m in re.finditer(rb"[A-Za-z0-9 _\-./:]{%d,}" % min_len, data):
        plain_runs.add((m.start(), m.end()))
    candidates = []
    for key in range(1, 256):
        table = bytes(b ^ key for b in range(256))
        decoded = data.translate(table)
        for m in re.finditer(rb"[A-Za-z0-9 _\-./:]{%d,}" % min_len, decoded):
            if (m.start(), m.end()) in plain_runs:
                continue
            text = m.group()
            # Already-readable source is plain text, not XOR encoding
            # (case-flip key 0x20 and +-1 shifts of plain strings).
            source = data[m.start():m.end()]
            printable = sum(1 for b in source if 0x20 <= b <= 0x7E)
            if printable > 0.92 * len(source):
                continue
            score = _xor_score(text)
            start, end = m.start(), m.end()
            if score < 3.4 or not _WORD.search(text):
                continue
            candidates.append((score, start, end, key, text))
    # Best first; suppress overlaps with a kept candidate.
    candidates.sort(key=lambda c: (-c[0], -(c[2] - c[1])))
    kept = []
    for score, s, e, key, text in candidates:
        if any(s < k[2] and e > k[1] for k in kept):
            continue
        kept.append((score, s, e, key, text))
        if len(kept) >= limit:
            break
    return [{
        "offset": s, "offset_hex": hex(s), "length": e - s,
        "xor_key": key, "xor_key_hex": hex(key),
        "plaintext_candidate": text.decode("ascii"),
        "score": round(score, 3),
        "confidence": "CANDIDATE_SINGLE_BYTE_XOR",
        "limits": "single-byte XOR only; plaintext is scored, not proven",
    } for score, s, e, key, text in sorted(kept, key=lambda c: -c[0])]


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def checksum_records(data: bytes) -> Dict[str, Any]:
    """Validate stored CRC32s in an unknown container.

    Exhaustive span search is O(n^2) incremental CRC, so it is bounded to
    small raw files; larger files get trailing-CRC checks only, declared.
    A validated record is proof for that span. Records that tile the file
    with gaps expose sibling records whose stored CRC can then be judged
    valid/invalid instead of merely extracted.
    """
    result: Dict[str, Any] = {"method": "crc32 span search", "validated": [],
                              "invalid_candidates": [], "searched_bytes": len(data)}
    n = len(data)
    if n < 16:
        result["limits"] = "file too small for checksum records"
        return result
    if n > 8192:
        # Trailing CRC32 (LE/BE) over all preceding bytes only.
        for endian, fmt in (("little", "<I"), ("big", ">I")):
            stored = struct.unpack(fmt, data[-4:])[0]
            if stored == _crc32(data[:-4]):
                result["validated"].append({
                    "span": [0, n - 4], "stored_offset": n - 4,
                    "stored_crc32": hex(stored), "endian": endian,
                    "evidence": "stored CRC32 equals CRC32 of preceding span"})
        result["limits"] = "file >8 KiB: trailing CRC32 only, no span search; span ends checked every 16 B"
        return result
    validated = []
    # Span ends checked every 16 B (record bodies are aligned in
    # practice) plus the exact tail; byte-exact exhaustive search is
    # O(n^2) single-byte CRC calls and hung the suite at 16 KiB.
    for start in range(n - 8):
        crc = 0
        end = start
        while end < n - 4:
            step = min(16, n - 4 - end)
            crc = zlib.crc32(data[end:end + step], crc)
            end += step
            if end - start < 16:
                continue
            stored = struct.unpack("<I", data[end:end + 4])[0]
            if stored == (crc & 0xFFFFFFFF):
                validated.append({"span": [start, end],
                                  "stored_offset": end,
                                  "stored_crc32": hex(stored),
                                  "endian": "little",
                                  "evidence": "stored CRC32 equals CRC32 of preceding span"})
    # Keep maximal non-overlapping records (longest span per stored offset).
    by_stored: Dict[int, Dict[str, Any]] = {}
    for rec in validated:
        cur = by_stored.get(rec["stored_offset"])
        if cur is None or rec["span"][1] - rec["span"][0] > cur["span"][1] - cur["span"][0]:
            by_stored[rec["stored_offset"]] = rec
    records = sorted(by_stored.values(), key=lambda r: r["span"][0])
    kept = []
    for rec in records:
        if kept and rec["span"][0] < kept[-1]["stored_offset"] + 4:
            continue
        kept.append(rec)
    result["validated"] = kept
    # Sibling inference: gaps between validated records that end with a
    # 4-byte value are candidate records; judge their trailing CRC over
    # the gap body after any header-like prefix that validated siblings
    # share. Without a shared prefix length this stays declared unknown.
    if len(kept) >= 2:
        # First record's prefix (file start to body) is the shared
        # header length; later prefixes are inflated by sibling gaps.
        prefix = kept[0]["span"][0]
        for i in range(len(kept) - 1):
            gap_start = kept[i]["stored_offset"] + 4
            gap_end = kept[i + 1]["span"][0] - prefix
            if gap_end - gap_start < 32:
                continue
            body_start = gap_start + prefix
            if gap_end - body_start < 16:
                continue
            stored = struct.unpack("<I", data[gap_end - 4:gap_end])[0]
            computed = _crc32(data[body_start:gap_end - 4])
            if stored != computed:
                result["invalid_candidates"].append({
                    "span": [body_start, gap_end - 4],
                    "stored_offset": gap_end - 4,
                    "stored_crc32": hex(stored),
                    "computed_crc32": hex(computed),
                    "evidence": "sibling record layout inferred from validated "
                                "records; stored CRC32 does not match body",
                    "confidence": "INFERRED_LAYOUT"})
    return result


def ecu_container(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse the ECUMAP01 calibration container when the magic matches.

    Format-specific and labelled as such: header, then per-map
    name/rows/cols/elem-size/signed, axes, body, trailing CRC32.
    Pattern verdicts (plateau, spike, step, monotonicity) are computed
    from the matrix, not asserted from labels.
    """
    if not data.startswith(b"ECUMAP01") or len(data) < 16:
        return None
    try:
        _ver, count, _res = struct.unpack("<HHI", data[8:16])
        off = 16
        maps = []
        for _ in range(count):
            name = data[off:off + 4].rstrip(b"\0").decode("ascii", "replace")
            rows, cols, elem, signed = struct.unpack("<HHBB", data[off + 4:off + 10])
            off += 10
            axis_r = list(struct.unpack("<%dH" % rows, data[off:off + 2 * rows])); off += 2 * rows
            axis_c = list(struct.unpack("<%dH" % cols, data[off:off + 2 * cols])); off += 2 * cols
            fmt = {1: "b" if signed else "B", 2: "h" if signed else "H",
                   4: "i" if signed else "I"}.get(elem)
            if fmt is None:
                return None
            total = rows * cols
            flat = list(struct.unpack("<%d%s" % (total, fmt),
                                      data[off:off + total * elem]))
            body = data[off:off + total * elem]; off += total * elem
            stored = struct.unpack("<I", data[off:off + 4])[0]; off += 4
            matrix = [flat[i * cols:(i + 1) * cols] for i in range(rows)]
            maps.append({
                "name": name, "rows": rows, "cols": cols,
                "element": ("i" if signed else "u") + str(elem * 8),
                "row_axis": axis_r, "col_axis": axis_c,
                "min": min(flat), "max": max(flat),
                "crc32_stored": hex(stored),
                "crc32_computed": hex(_crc32(body)),
                "crc32_valid": stored == _crc32(body),
                "patterns": _map_patterns(matrix),
            })
        return {"format": "ECUMAP01", "maps": maps,
                "evidence": "magic + record layout parse; CRC32 per map body"}
    except Exception:
        return None


def _map_patterns(m: List[List[int]]) -> Dict[str, Any]:
    rows, cols = len(m), len(m[0])
    flat = [v for row in m for v in row]
    mean = sum(flat) / len(flat)
    var = sum((v - mean) ** 2 for v in flat) / len(flat)
    sd = math.sqrt(var) or 1.0
    spikes = []
    for r in range(rows):
        for c in range(cols):
            neigh = [m[rr][cc] for rr in (r - 1, r, r + 1) for cc in (c - 1, c, c + 1)
                     if 0 <= rr < rows and 0 <= cc < cols and (rr, cc) != (r, c)]
            local = sum(neigh) / len(neigh)
            if abs(m[r][c] - local) > 4 * sd * 0.5 and abs(m[r][c] - local) > 100:
                spikes.append({"row": r, "col": c, "value": m[r][c],
                               "neighbour_mean": round(local, 1),
                               "z_score": round((m[r][c] - mean) / sd, 2)})
    plateaus = []
    seen = set()
    for r in range(rows):
        for c in range(cols):
            v = m[r][c]
            if (r, c) in seen:
                continue
            cells = [(rr, cc) for rr in range(rows) for cc in range(cols)
                     if m[rr][cc] == v]
            if len(cells) >= 9:
                rs = [x[0] for x in cells]; cs = [x[1] for x in cells]
                if max(rs) - min(rs) + 1 >= 3 and max(cs) - min(cs) + 1 >= 3:
                    plateaus.append({"value": v, "rows": [min(rs), max(rs)],
                                     "cols": [min(cs), max(cs)],
                                     "cells": len(cells)})
                    seen.update(cells)
    steps = []
    for r in range(1, rows):
        deltas = [m[r][c] - m[r - 1][c] for c in range(cols)]
        if deltas and max(deltas) - min(deltas) <= 2 and abs(sum(deltas) / cols) >= 50:
            steps.append({"between_rows": [r - 1, r],
                          "mean_delta": round(sum(deltas) / cols, 1)})
    mono_rows = all(all(m[r][c] <= m[r][c + 1] for c in range(cols - 1))
                    for r in range(rows))
    return {"spikes": spikes, "plateaus": plateaus, "row_steps": steps,
            "rows_monotonic_non_decreasing": mono_rows}



# --- Strings and crypto constants (ransomware-analysis gap, 2026-12-22) ---
_CRYPTO_CONSTANTS = {
    "tea_delta_0x9e3779b9": bytes.fromhex("b979379e"),
    "chacha_sigma": b"expand 32-byte k",
    "sha256_initial_0x6a09e667": bytes.fromhex("67e6096a"),
    "md5_initial_0x67452301": bytes.fromhex("01234567"),
    "aes_rcon": bytes([1, 2, 4, 8, 16, 32, 64, 128, 27, 54]),
}
_INTERESTING = re.compile(
    rb"(?i)(key|secret|password|token|ransom|bitcoin|wallet|decrypt|"
    rb"encrypt|private|credential|\.onion|http[s]?://)")


def extract_strings(data: bytes, min_len: int = 6, cap: int = 200) -> Dict[str, Any]:
    """ASCII and UTF-16LE strings with offsets; interesting ones first.

    Evidence, not verdict: a string's presence proves presence only.
    """
    if min_len < 1 or cap < 0:
        raise ValueError("min_len must be positive and cap must be nonnegative")
    interesting, regular = [], []
    total = flagged = 0
    # Keep only the first cap entries of each group. Ordering is stable
    # within a group, ASCII before UTF-16LE, even if most matches are omitted.
    for pattern, width, encoding in (
        (rb"[\x20-\x7e]{%d,}", 1, "ascii"),
        (rb"(?:[\x20-\x7e]\x00){%d,}", 2, "utf16le"),
    ):
        for match in re.finditer(pattern % min_len, data):
            total += 1
            start = match.start()
            preview = data[start:min(match.end(), start + 200 * width):width]
            if _INTERESTING.search(preview):
                flagged += 1
                group = interesting
            else:
                group = regular
            if len(group) < cap:
                group.append({"offset": start, "encoding": encoding,
                              "text": preview.decode("ascii")})
    return {"count": total, "interesting_count": flagged,
            "strings": (interesting + regular)[:cap], "truncated": total > cap}


def crypto_constants(data: bytes) -> List[Dict[str, Any]]:
    hits = []
    for name, needle in _CRYPTO_CONSTANTS.items():
        start = 0
        while True:
            i = data.find(needle, start)
            if i < 0:
                break
            hits.append({"constant": name, "offset": i})
            start = i + 1
            if len(hits) >= 64:
                return hits
    return hits


_SIGNATURES = {
    "jpeg": (b"\xff\xd8\xff", b"\xff\xd9"),
    "png": (b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82"),
    "pdf": (b"%PDF-", b"%%EOF"),
    "zip": (b"PK\x03\x04", b"PK\x05\x06"),
    "elf": (b"\x7fELF", None),
    "pe_mz": (b"MZ", None),
    "gzip": (b"\x1f\x8b", None),
    "sqlite": (b"SQLite format 3\x00", None),
}


def carve_signatures(data: bytes, cap: int = 128) -> list:
    """Deleted-file carving evidence: signature hits with footer spans.

    A hit proves the signature bytes exist at the offset, not that a
    whole valid file survives; span is declared only when a footer
    follows within the scanned buffer.
    """
    hits = []
    for kind, (head, foot) in _SIGNATURES.items():
        start = 0
        while len(hits) < cap:
            i = data.find(head, start)
            if i < 0:
                break
            entry = {"kind": kind, "offset": i, "span_bytes": None}
            if foot:
                j = data.find(foot, i + len(head))
                if j >= 0:
                    entry["span_bytes"] = j + len(foot) - i
            hits.append(entry)
            start = i + 1
    return sorted(hits, key=lambda h: h["offset"])

def audit_embedded_data(data: bytes) -> Dict[str, Any]:
    """Run all embedded-data detectors over a bounded buffer."""
    scanned = data[:MAX_SCAN_BYTES]
    result: Dict[str, Any] = {
        "scanned_bytes": len(scanned),
        "truncated": len(data) > MAX_SCAN_BYTES,
        "entropy_regions": entropy_regions(scanned),
        "permutation_tables": permutation_tables(scanned),
        "xor_strings": xor_strings(scanned[:128 * 1024]),
        "xor_scanned_bytes": min(len(scanned), 128 * 1024),
        "strings": extract_strings(scanned),
        "crypto_constants": crypto_constants(scanned),
        "carved_signatures": carve_signatures(scanned),
    }
    ecu = ecu_container(scanned)
    if ecu:
        result["calibration_container"] = ecu
    else:
        result["checksum_records"] = checksum_records(scanned)
    findings = (len(result["entropy_regions"])
                + len(result["permutation_tables"])
                + len(result["xor_strings"]))
    if ecu:
        # The container and each map whose CRC fails are findings;
        # counting only the generic detectors reported 0 for a
        # calibration file with a proven-corrupt map (2026-12-21).
        findings += 1 + sum(1 for m in ecu["maps"]
                            if not m.get("crc32_valid", True))
    else:
        records = result["checksum_records"]
        findings += (len(records["validated"])
                     + len(records["invalid_candidates"]))
    result["findings_count"] = findings
    return result
