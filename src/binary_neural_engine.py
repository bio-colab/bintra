#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Bintra: Windows-First Binary & Program Reverse Engineering Engine.
Provides Deep PE32/PE32+ Inspection & Spatial RVA Mapping, REX-Aware Continuous Deobfuscation,
Cross-Architecture Semantic Function Matching with Transition Bigrams,
Instruction-Boundary Proprioceptive Surgical Binary Patching with Nociceptive Guards,
and Hybrid Binary Dissection (DirectML, WinML, ONNX Runtime, GGUF, TFLite, Safetensors, Entropy).
"""
from __future__ import annotations

import sys
import os
import struct
import zipfile
import mmap
import tempfile
import io
import json
from typing import Dict, Any, List, Tuple, Optional, Union
class _LazyNumpy:
    # numpy import costs ~160ms; defer until first real use so inspect/
    # host paths that never touch arrays start fast.
    _mod = None
    def __getattr__(self, name):
        if _LazyNumpy._mod is None:
            import numpy
            _LazyNumpy._mod = numpy
        return getattr(_LazyNumpy._mod, name)
np = _LazyNumpy()
def _patterns():
    # Lazy: binary_patterns imports numpy; engine import must stay cheap.
    import binary_patterns
    return binary_patterns


from security._win32 import open_read
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32, CS_ARCH_ARM64, CS_MODE_ARM
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


def _ensure_utf8_stdio() -> None:
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


from binary_inspector import BinaryFormatInspector  # noqa: F401  (re-export; split out in weakness roadmap item 3)




class ContinuousDeobfuscator:
    """
    Exploratory Smell, Discriminative Taste & Sense of Rhythm:
    Recovers control flow graphs from flattened dispatcher loops and REX-aware opaque predicates.
    """

    X86_REGS_32_64 = [
        "EAX/RAX", "ECX/RCX", "EDX/RDX", "EBX/RBX",
        "ESP/RSP", "EBP/RBP", "ESI/RSI", "EDI/RDI",
        "R8D/R8", "R9D/R9", "R10D/R10", "R11D/R11",
        "R12D/R12", "R13D/R13", "R14D/R14", "R15D/R15"
    ]

    # After xor/sub/cmp of a register with itself the flag state is fully
    # known: ZF=1, SF=0, CF=0, OF=0, PF=1 (zero has even parity). Every
    # conditional jump is therefore decided, not just JE/JNE -- crafted
    # ground truth (audit area 4) showed 11/22 known predicates missed:
    # cmp-self sources, jae/jb/jg/jle/js/jns/jo/jp outcomes, and a flag-safe
    # push between the zeroing instruction and the jump.
    # mnemonic -> always taken?
    JCC_AFTER_SELF_ZERO = {
        "jo": False, "jno": True,
        "jb": False, "jnae": False, "jc": False,
        "jae": True, "jnb": True, "jnc": True,
        "je": True, "jz": True, "jne": False, "jnz": False,
        "jbe": True, "jna": True, "ja": False, "jnbe": False,
        "js": False, "jns": True, "jp": True, "jpe": True,
        "jnp": False, "jpo": False,
        "jl": False, "jnge": False, "jge": True, "jnl": True,
        "jle": True, "jng": True, "jg": False, "jnle": False,
    }
    # Condition-code low nibble (0x70-0x7F / 0x0F 0x80-0x8F) -> always taken?
    JCC_CC_AFTER_SELF_ZERO = [
        False, True, False, True, True, False, True, False,
        False, True, True, False, False, True, True, False,
    ]
    FLAG_SAFE_MNEMONICS = (
        "mov", "movzx", "movsx", "movsxd", "lea", "nop", "xchg",
        "push", "pop", "pushfq", "popfq", "pushfd", "popfd",
        "endbr64", "endbr32",
    )

    @staticmethod
    def is_register_zeroing(
        b0: int,
        b1: int,
        rex_prefix: Optional[int] = None
    ) -> Tuple[bool, Optional[str]]:
        """
        Strictly verifies if an instruction zeroes a register (full_reg == full_rm with Mod=11).
        Correctly accounts for x86-64 REX.R and REX.B extension bits so 'xor r8, rax' (49 31 C0)
        is NEVER falsely classified as register zeroing. CMP reg,reg (0x39/0x3B)
        does not zero the register but fixes the identical known flag state,
        so it is accepted as an opaque-predicate source with a CMP desc.
        """
        if b0 in (0x31, 0x33, 0x29, 0x2B, 0x39, 0x3B):
            mod = (b1 >> 6) & 3
            reg = (b1 >> 3) & 7
            rm = b1 & 7
            if rex_prefix is not None and 0x40 <= rex_prefix <= 0x4F:
                rex_r = (rex_prefix >> 2) & 1
                rex_b = rex_prefix & 1
                full_reg = (rex_r << 3) | reg
                full_rm = (rex_b << 3) | rm
            else:
                full_reg = reg
                full_rm = rm

            if mod == 3 and full_reg == full_rm:
                op = "XOR" if b0 in (0x31, 0x33) else "CMP" if b0 in (0x39, 0x3B) else "SUB"
                reg_name = ContinuousDeobfuscator.X86_REGS_32_64[full_reg]
                return True, f"{op} {reg_name}, {reg_name}"
        return False, None


    _REG_CANON = {}
    for _base, _names in {
        "rax": ("rax", "eax", "ax", "al", "ah"), "rbx": ("rbx", "ebx", "bx", "bl", "bh"),
        "rcx": ("rcx", "ecx", "cx", "cl", "ch"), "rdx": ("rdx", "edx", "dx", "dl", "dh"),
        "rsi": ("rsi", "esi", "si", "sil"), "rdi": ("rdi", "edi", "di", "dil"),
        "rbp": ("rbp", "ebp", "bp", "bpl"), "rsp": ("rsp", "esp", "sp", "spl"),
    }.items():
        for _n in _names:
            _REG_CANON[_n] = _base
    for _i in range(8, 16):
        for _suf in ("", "d", "w", "b"):
            _REG_CANON[f"r{_i}{_suf}"] = f"r{_i}"

    @staticmethod
    def _algebraic_parity_predicates(instructions) -> List[Dict[str, Any]]:
        """x*x + x is always even: test bit0 + cmovne/jne is decided.

        Measured false negative 2026-12-21: gcc compiled
        ``(x*x+x)%2==0`` to imul/add/test al,1/cmovne and the zeroing-only
        detector reported 0. Origin tracking through mov copies (register
        and stack slot) proves both operands are the same value; without
        that proof nothing is reported.
        """
        canon = ContinuousDeobfuscator._REG_CANON
        def reg(op):
            return canon.get(op.strip())
        origins: Dict[str, str] = {}
        mem_origins: Dict[str, str] = {}
        squared: Dict[str, str] = {}
        even: Dict[str, int] = {}
        # Mutating a register mints a fresh origin token (reg@address):
        # falling back to register identity would equate x+1 with x and
        # report x*x+(x+1) as always even.
        findings = []
        for idx, insn in enumerate(instructions):
            m = insn.mnemonic.lower()
            ops = [op.strip().lower() for op in insn.op_str.lower().split(",")]
            if m in ("ret", "call") or m.startswith("j"):
                origins.clear(); squared.clear(); even.clear()
                continue
            if m == "mov" and len(ops) == 2:
                dst, src = reg(ops[0]), reg(ops[1])
                if dst and src:
                    origins[dst] = origins.get(src, src)
                    squared.pop(dst, None); even.pop(dst, None)
                elif dst and ops[1].startswith(("dword ptr", "qword ptr", "[")):
                    origins[dst] = mem_origins.get(ops[1], ops[1])
                    squared.pop(dst, None); even.pop(dst, None)
                elif src and ops[0].startswith(("dword ptr", "qword ptr", "[")):
                    mem_origins[ops[0]] = origins.get(src, src)
                continue
            if m == "imul" and len(ops) == 2:
                dst, src = reg(ops[0]), reg(ops[1])
                if dst and src and origins.get(dst, dst) == origins.get(src, src):
                    squared[dst] = origins.get(dst, dst)
                    even.pop(dst, None)
                elif dst:
                    squared.pop(dst, None); even.pop(dst, None)
                    origins[dst] = f"{dst}@{insn.address}"
                continue
            if m == "add" and len(ops) == 2:
                dst, src = reg(ops[0]), reg(ops[1])
                if dst and src and dst in squared and \
                        origins.get(src, src) == squared[dst]:
                    even[dst] = insn.address
                elif dst:
                    squared.pop(dst, None); even.pop(dst, None)
                    origins[dst] = f"{dst}@{insn.address}"
                continue
            if m in ("test", "and") and len(ops) == 2 and ops[1] == "1":
                dst = reg(ops[0])
                if dst and dst in even:
                    for nxt in instructions[idx + 1:idx + 4]:
                        nm = nxt.mnemonic.lower()
                        if nm in ("cmovne", "jne", "jnz", "cmove", "je", "jz"):
                            taken = nm in ("cmove", "je", "jz")
                            findings.append({
                                "type": "OPAQUE_PREDICATE_ALWAYS_TRUE" if taken
                                        else "OPAQUE_PREDICATE_ALWAYS_FALSE",
                                "offset": even[dst],
                                "length": (nxt.address + nxt.size) - even[dst],
                                "zeroing_instruction": "x*x + x (always even)",
                                "jump_type": f"{nm.upper()} after test bit0 of x*x+x",
                                "description": (
                                    "x*x+x is even for every integer x, so bit0 is "
                                    f"always 0 and {nm.upper()} is "
                                    f"{'ALWAYS' if taken else 'NEVER'} taken; "
                                    "the other branch is dead code."),
                                "target_rel_offset": nxt.op_str,
                                "suggested_simplification": (
                                    "Keep the even branch; the odd branch is dead"),
                                "evidence": "origin-tracked imul/add/test sequence",
                            })
                            break
                        if nm not in ContinuousDeobfuscator.FLAG_SAFE_MNEMONICS \
                                and nm != "mov":
                            break
                continue
            # Any other write to a tracked register invalidates it.
            if ops:
                dst = reg(ops[0])
                if dst and m not in ("cmp", "test", "push"):
                    squared.pop(dst, None); even.pop(dst, None)
                    origins[dst] = f"{dst}@{insn.address}"
        return findings

    @staticmethod
    def analyze_opaque_predicates(
        code_bytes: bytes,
        is_64bit: Optional[bool] = None
    ) -> List[Dict[str, Any]]:
        """Identifies genuine algebraic zeroing predicates with strict instruction-boundary disassembly."""
        findings = []

        if HAS_CAPSTONE:
            try:
                if is_64bit is True:
                    mode = CS_MODE_64
                elif is_64bit is False:
                    mode = CS_MODE_32
                else:
                    # Auto-detect architecture: REX.W or 64-bit prefixes vs 32-bit markers
                    has_rex_w = (b"\x48\x89" in code_bytes or b"\x48\x8b" in code_bytes or b"\x48\x83" in code_bytes or b"\x48\x31" in code_bytes)
                    has_32_markers = (b"\x55\x8b\xec" in code_bytes or b"\x56\x8b\xf1" in code_bytes or b"\x64\xa1\x00\x00\x00\x00" in code_bytes)
                    if has_rex_w:
                        mode = CS_MODE_64
                    elif has_32_markers:
                        mode = CS_MODE_32
                    else:
                        mode = CS_MODE_64

                md = Cs(CS_ARCH_X86, mode)
                instructions = []
                cur_off = 0
                n_bytes = len(code_bytes)
                while cur_off < n_bytes:
                    chunk = code_bytes[cur_off:cur_off + 65536]
                    chunk_insns = list(md.disasm(chunk, cur_off))
                    if chunk_insns:
                        instructions.extend(chunk_insns)
                        last_insn = chunk_insns[-1]
                        next_off = last_insn.address + last_insn.size
                        cur_off = next_off if next_off > cur_off else cur_off + 1
                    else:
                        cur_off += 1

                for idx, insn in enumerate(instructions):
                    m = insn.mnemonic.lower()
                    ops = [op.strip() for op in insn.op_str.lower().split(",")]

                    is_zero = False
                    desc = None
                    # xor/sub zero the register; cmp reg,reg leaves the
                    # register but sets the identical known flag state.
                    if m in ("xor", "sub", "cmp") and len(ops) == 2 and ops[0] == ops[1] and ops[0]:
                        is_zero = True
                        desc = f"{m.upper()} {ops[0].upper()}, {ops[1].upper()}"

                    if is_zero:
                        # Look ahead through flag-safe instructions only;
                        # anything else (inc, cmp imm, ...) rewrites flags
                        # and the predicate is no longer known.
                        for next_idx in range(idx + 1, min(idx + 4, len(instructions))):
                            next_insn = instructions[next_idx]
                            prev = instructions[next_idx-1]
                            if next_insn.address != prev.address + prev.size:
                                break
                            next_m = next_insn.mnemonic.lower()
                            if next_m in ContinuousDeobfuscator.JCC_AFTER_SELF_ZERO:
                                always = ContinuousDeobfuscator.JCC_AFTER_SELF_ZERO[next_m]
                                total_len = (next_insn.address + next_insn.size) - insn.address
                                findings.append({
                                    "type": ("OPAQUE_PREDICATE_ALWAYS_TRUE" if always
                                             else "OPAQUE_PREDICATE_ALWAYS_FALSE"),
                                    "offset": insn.address,
                                    "length": total_len,
                                    "zeroing_instruction": desc,
                                    "jump_type": f"{next_m.upper()} (flags fixed by {desc}: ZF=1 SF=0 CF=0 OF=0 PF=1)",
                                    "description": (
                                        f"{desc} guarantees ZF=1, SF=0, CF=0, OF=0, PF=1. "
                                        f"{next_m.upper()} is {'ALWAYS' if always else 'NEVER'} taken. "
                                        f"{'Fallthrough branch' if always else 'Jump target'} is dead code."
                                    ),
                                    "scope": "local_sequence",
                                    "target_rel_offset": next_insn.op_str,
                                    "suggested_simplification": (
                                        f"JMP to target ({next_insn.op_str}) or NOP fallthrough"
                                        if always else f"Replace {next_m.upper()} with NOPs"
                                    ),

                                })
                                break
                            elif next_m in ContinuousDeobfuscator.FLAG_SAFE_MNEMONICS:
                                continue
                            else:
                                break
                findings.extend(
                    ContinuousDeobfuscator._algebraic_parity_predicates(instructions))
                findings.extend(_patterns().parity_branches(instructions))
                # The local parity detector and the upstream one report the
                # same predicate with different start offsets (test/and vs
                # sequence start); dedupe by overlapping range + type,
                # keeping the widest span, so one branch counts once.
                deduped: List[Dict[str, Any]] = []
                for f in findings:
                    start, end = f["offset"], f["offset"] + f.get("length", 0)
                    for i, kept in enumerate(deduped):
                        k_start = kept["offset"]
                        k_end = k_start + kept.get("length", 0)
                        if kept["type"] == f["type"] and start < k_end and k_start < end:
                            if end - start > k_end - k_start:
                                deduped[i] = f
                            break
                    else:
                        deduped.append(f)
                deduped.sort(key=lambda f: f["offset"])
                return deduped
            except Exception:
                pass

        # Fallback linear scanner
        i = 0
        n = len(code_bytes)
        while i < n - 3:
            rex_prefix: Optional[int] = None
            insn_start = i
            if 0x40 <= code_bytes[i] <= 0x4F and i + 2 < n:
                rex_prefix = code_bytes[i]
                op_idx = i + 1
            else:
                op_idx = i

            if op_idx + 1 >= n:
                break

            prefix_len = 1 if rex_prefix is not None else 0
            b0 = code_bytes[op_idx]
            b1 = code_bytes[op_idx + 1]
            is_arith = b0 in (0x31, 0x33, 0x29, 0x2B, 0x39, 0x3B)
            insn_len = prefix_len + 2

            is_zero, desc = ContinuousDeobfuscator.is_register_zeroing(
                b0, b1, rex_prefix=rex_prefix
            )
            if is_zero:
                # Lookahead through flag-preserving instructions (NOP, MOV)
                cur_pos = op_idx + 2
                lookahead_steps = 0
                found_jcc = False
                while cur_pos < n and lookahead_steps < 3:
                    b_cur = code_bytes[cur_pos]
                    if b_cur == 0x90:  # NOP
                        cur_pos += 1
                        lookahead_steps += 1
                        continue
                    elif 0xB8 <= b_cur <= 0xBF and cur_pos + 5 <= n:  # MOV reg32, imm32
                        cur_pos += 5
                        lookahead_steps += 1
                        continue
                    elif b_cur in (0x89, 0x8B) and cur_pos + 2 <= n:  # MOV reg, reg (Mod=11)
                        if (code_bytes[cur_pos + 1] >> 6) == 3:
                            cur_pos += 2
                            lookahead_steps += 1
                            continue
                        break
                    elif 0x50 <= b_cur <= 0x5F:  # PUSH/POP reg: flag-safe
                        cur_pos += 1
                        lookahead_steps += 1
                        continue
                    elif 0x70 <= b_cur <= 0x7F and cur_pos + 1 < n:  # Jcc rel8
                        always = ContinuousDeobfuscator.JCC_CC_AFTER_SELF_ZERO[b_cur & 0x0F]
                        offset = struct.unpack("b", bytes([code_bytes[cur_pos + 1]]))[0]
                        total_len = (cur_pos + 2) - insn_start
                        findings.append({
                            "type": ("OPAQUE_PREDICATE_ALWAYS_TRUE" if always
                                     else "OPAQUE_PREDICATE_ALWAYS_FALSE"),
                            "offset": insn_start,
                            "length": total_len,
                            "zeroing_instruction": desc,
                            "jump_type": f"Jcc rel8 cc=0x{b_cur & 0x0F:X} (flags fixed by {desc})",
                            "description": f"{desc} guarantees ZF=1, SF=0, CF=0, OF=0, PF=1. Jump is {'ALWAYS' if always else 'NEVER'} taken.",
                            "target_rel_offset": offset,
                            "suggested_simplification": (
                                f"JMP to target offset (+{offset}) or NOP fallthrough"
                                if always else "Replace Jcc with 2x NOP (0x90)"),
                        })
                        i = cur_pos + 2
                        found_jcc = True
                        break
                    elif b_cur == 0x0F and cur_pos + 5 < n and 0x80 <= code_bytes[cur_pos + 1] <= 0x8F:
                        always = ContinuousDeobfuscator.JCC_CC_AFTER_SELF_ZERO[code_bytes[cur_pos + 1] & 0x0F]
                        rel32 = struct.unpack("<i", code_bytes[cur_pos + 2:cur_pos + 6])[0]
                        total_len = (cur_pos + 6) - insn_start
                        findings.append({
                            "type": ("OPAQUE_PREDICATE_ALWAYS_TRUE" if always
                                     else "OPAQUE_PREDICATE_ALWAYS_FALSE"),
                            "offset": insn_start,
                            "length": total_len,
                            "zeroing_instruction": desc,
                            "jump_type": f"Jcc rel32 cc=0x{code_bytes[cur_pos + 1] & 0x0F:X} (flags fixed by {desc})",
                            "description": f"{desc} guarantees ZF=1, SF=0, CF=0, OF=0, PF=1. Jump is {'ALWAYS' if always else 'NEVER'} taken.",
                            "target_rel_offset": rel32,
                            "suggested_simplification": (
                                f"JMP to target offset (+{rel32}) or NOP fallthrough"
                                if always else "Replace Jcc with 6x NOP (0x90)"),
                        })
                        i = cur_pos + 6
                        found_jcc = True
                        break
                    else:
                        break

                if found_jcc:
                    continue

            # Advance by instruction length if valid arithmetic instruction was inspected, avoiding misaligned rescan
            if is_arith:
                i = insn_start + insn_len
            else:
                i += 1

        return findings


    @staticmethod
    def detect_control_flow_flattening(
        code_bytes: bytes,
        is_64bit: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Detects Control Flow Flattening (CFF) dispatcher loops and measures rhythmic cadence.
        Uses Capstone instruction-boundary decoding when available so immediate/displacement
        operands inside multi-byte instructions cannot mimic opcodes.
        """
        state_comparisons = []
        state_assignments = []

        n = len(code_bytes)
        if is_64bit is None:
            # Infer x64 only when clear 64-bit REX.W stack/frame idioms outweigh 32-bit EBP prologues
            x64_hints = code_bytes.count(b"\x48\x83\xEC") + code_bytes.count(b"\x48\x89\x5C\x24") + code_bytes.count(b"\x48\x8B")
            x86_hints = code_bytes.count(b"\x55\x8B\xEC") + code_bytes.count(b"\x8B\xFF\x55\x8B\xEC")
            effective_64 = (x64_hints > x86_hints * 2 and x64_hints >= 4)
        else:
            effective_64 = bool(is_64bit)

        def _match_at(i: int, avail: int) -> int:
            # 1. 32-bit EBP Frame Pointer: CMP [ebp+disp8], imm32 (81 7D disp8 imm32)
            if avail >= 7 and i + 6 < n and code_bytes[i] == 0x81 and code_bytes[i + 1] == 0x7D:
                imm = struct.unpack("<I", code_bytes[i + 3:i + 7])[0]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "stack_var_offset": code_bytes[i + 2],
                    "mechanism": "EBP_DISP8_CMP32",
                })
                return 7
            # 2. 32-bit EBP Frame Pointer: CMP [ebp+disp8], imm8 (83 7D disp8 imm8)
            if avail >= 4 and i + 3 < n and code_bytes[i] == 0x83 and code_bytes[i + 1] == 0x7D:
                imm = code_bytes[i + 3]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "stack_var_offset": code_bytes[i + 2],
                    "mechanism": "EBP_DISP8_CMP8",
                })
                return 4
            # 3. 32-bit EBP Frame Pointer: MOV [ebp+disp8], imm32 (C7 45 disp8 imm32)
            if avail >= 7 and i + 6 < n and code_bytes[i] == 0xC7 and code_bytes[i + 1] == 0x45:
                imm = struct.unpack("<I", code_bytes[i + 3:i + 7])[0]
                state_assignments.append({
                    "offset": i,
                    "target_state": hex(imm),
                    "stack_var_offset": code_bytes[i + 2],
                    "mechanism": "EBP_DISP8_MOV32",
                })
                return 7
            # 4. 64-bit RSP Stack Pointer: CMP [rsp+disp8], imm32 (81 7C 24 disp8 imm32)
            if avail >= 8 and i + 7 < n and code_bytes[i] == 0x81 and code_bytes[i + 1] == 0x7C and code_bytes[i + 2] == 0x24:
                imm = struct.unpack("<I", code_bytes[i + 4:i + 8])[0]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "stack_var_offset": code_bytes[i + 3],
                    "mechanism": "RSP_DISP8_CMP32",
                })
                return 8
            # 5. 64-bit RSP Stack Pointer: CMP [rsp+disp8], imm8 (83 7C 24 disp8 imm8)
            if avail >= 5 and i + 4 < n and code_bytes[i] == 0x83 and code_bytes[i + 1] == 0x7C and code_bytes[i + 2] == 0x24:
                imm = code_bytes[i + 4]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "stack_var_offset": code_bytes[i + 3],
                    "mechanism": "RSP_DISP8_CMP8",
                })
                return 5
            # 6. 64-bit RSP Stack Pointer: MOV [rsp+disp8], imm32 (C7 44 24 disp8 imm32)
            if avail >= 8 and i + 7 < n and code_bytes[i] == 0xC7 and code_bytes[i + 1] == 0x44 and code_bytes[i + 2] == 0x24:
                imm = struct.unpack("<I", code_bytes[i + 4:i + 8])[0]
                state_assignments.append({
                    "offset": i,
                    "target_state": hex(imm),
                    "stack_var_offset": code_bytes[i + 3],
                    "mechanism": "RSP_DISP8_MOV32",
                })
                return 8
            # 7. Register state variable: CMP reg32, imm32 (81 F8..FF imm32)
            if avail >= 6 and i + 5 < n and code_bytes[i] == 0x81 and 0xF8 <= code_bytes[i + 1] <= 0xFF:
                imm = struct.unpack("<I", code_bytes[i + 2:i + 6])[0]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "register_id": code_bytes[i + 1] - 0xF8,
                    "mechanism": "REG_CMP32",
                })
                return 6
            # 8. Register state variable: CMP reg32, imm8 (83 F8..FF imm8)
            if avail >= 3 and i + 2 < n and code_bytes[i] == 0x83 and 0xF8 <= code_bytes[i + 1] <= 0xFF:
                imm = code_bytes[i + 2]
                state_comparisons.append({
                    "offset": i,
                    "state_value": hex(imm),
                    "register_id": code_bytes[i + 1] - 0xF8,
                    "mechanism": "REG_CMP8",
                })
                return 3
            # 9. Register state assignment: MOV reg32, imm32 (B8..BF imm32)
            if avail >= 5 and i + 4 < n and 0xB8 <= code_bytes[i] <= 0xBF:
                imm = struct.unpack("<I", code_bytes[i + 1:i + 5])[0]
                state_assignments.append({
                    "offset": i,
                    "target_state": hex(imm),
                    "register_id": code_bytes[i] - 0xB8,
                    "mechanism": "REG_MOV32",
                })
                return 5
            return 1

        if HAS_CAPSTONE:
            md = Cs(CS_ARCH_X86, CS_MODE_64 if effective_64 else CS_MODE_32)
            pos = 0
            mv = memoryview(code_bytes)
            while pos < n - 2:
                decoded_any = False
                for ins_addr, ins_size, _mnem, _op in md.disasm_lite(mv[pos:], pos):
                    decoded_any = True
                    _match_at(ins_addr, ins_size)
                    pos = ins_addr + ins_size
                if not decoded_any:
                    pos += 1
        else:
            i = 0
            while i < n - 3:
                i += _match_at(i, n - i)

        # Noise / entropy rejection: random bytes or compressed payload cannot be CFF
        ent = BinaryFormatInspector.compute_shannon_entropy(code_bytes)
        if len(code_bytes) >= 512 and ent >= 7.4:
            return {
                "has_control_flow_flattening": False,
                "dispatcher_comparisons_count": 0,
                "state_transitions_count": 0,
                "dispatcher_cadence_regularity": 0.0,
                "detected_state_states": [],
                "unflattening_strategy": "Control flow appears canonical/unflattened (high entropy data/noise)."
            }

        # Genuine CFF requires comparisons and assignments to cluster on the SAME state variable location
        def _resolve_var_identity(entry: dict) -> tuple:
            mech = entry.get("mechanism", "")
            if "EBP" in mech:
                return ("ebp", entry.get("stack_var_offset"))
            elif "RSP" in mech:
                return ("rsp", entry.get("stack_var_offset"))
            elif "REG" in mech:
                return ("reg", entry.get("register_id"))
            return ("unknown", None)

        def _same_function_region(off_a: int, off_b: int) -> bool:
            lo, hi = (off_a, off_b) if off_a <= off_b else (off_b, off_a)
            return code_bytes.find(b"\xCC\xCC", lo, hi) == -1

        cmps_by_var_entries: Dict[tuple, List[dict]] = {}
        for c in state_comparisons:
            key = _resolve_var_identity(c)
            if key[0] != "unknown":
                cmps_by_var_entries.setdefault(key, []).append(c)

        assigns_by_var_entries: Dict[tuple, List[dict]] = {}
        for a in state_assignments:
            key = _resolve_var_identity(a)
            if key[0] != "unknown":
                assigns_by_var_entries.setdefault(key, []).append(a)

        has_cff = False
        detected_states = set()
        best_cadence = 0.0

        for var_key, entries in cmps_by_var_entries.items():
            if len(entries) < 3:
                continue
            sorted_entries = sorted(entries, key=lambda e: e["offset"])
            # O(N) two-pointer sliding window to find localized dispatcher loop within 1024 bytes
            right = 0
            for left in range(len(sorted_entries)):
                limit = sorted_entries[left]["offset"] + 1024
                while right < len(sorted_entries) and sorted_entries[right]["offset"] <= limit:
                    right += 1
                window_entries = sorted_entries[left:right]
                # Keep only comparisons within the same function segment as window_entries[0]
                if len(window_entries) >= 3 and not _same_function_region(window_entries[0]["offset"], window_entries[-1]["offset"]):
                    continue
                win_states = {e["state_value"] for e in window_entries}
                if len(win_states) >= 3:
                    win_offsets = [e["offset"] for e in window_entries]
                    intervals = np.diff(win_offsets).astype(np.float32)
                    if len(intervals) >= 2:
                        mean_int = float(np.mean(intervals))
                        std_int = float(np.std(intervals))
                        reg = float(1.0 / (1.0 + (std_int / max(mean_int, 1.0))))
                        best_cadence = max(best_cadence, reg)

                        var_assign_entries = assigns_by_var_entries.get(var_key, [])
                        assign_radius = 512 if var_key[0] == "reg" else 2048
                        nearby_assign_entries = [
                            ae for ae in var_assign_entries
                            if (abs(ae["offset"] - win_offsets[0]) <= assign_radius or abs(ae["offset"] - win_offsets[-1]) <= assign_radius)
                            and _same_function_region(ae["offset"], win_offsets[0])
                        ]
                        min_nearby = 3
                        if len(nearby_assign_entries) >= min_nearby and reg >= 0.35:
                            if var_key[0] == "reg":
                                # Avoid MSVC CRT / switch boolean / accumulator reuse false positives on volatile registers:
                                # ignore trivial boolean {0, 1} return idioms unless real non-boolean state constants cycle.
                                cmp_ints = {int(s, 16) for s in win_states}
                                assign_ints = {int(ae["target_state"], 16) for ae in nearby_assign_entries}
                                non_trivial_overlap = (cmp_ints & assign_ints) - {0, 1}
                                win_span = win_offsets[-1] - win_offsets[0]
                                cmp32_cnt = sum(1 for e in window_entries if e.get("mechanism") == "REG_CMP32")
                                tight_dispatcher = (win_span <= 192 and cmp32_cnt >= 2 and len(non_trivial_overlap) >= 1)
                                feedback_loop = (len(non_trivial_overlap) >= 2)
                                if not (len(assign_ints) >= 2 and (tight_dispatcher or feedback_loop)):
                                    continue
                            has_cff = True
                            for ws in win_states:
                                detected_states.add(ws)
                            break
                if has_cff:
                    break
            if has_cff:
                break

        # Fallback cadence computation for overall rhythm reporting
        if best_cadence > 0.0:
            cadence_regularity = best_cadence
        else:
            cmp_offsets = [c["offset"] for c in state_comparisons]
            if len(cmp_offsets) >= 2:
                intervals = np.diff(cmp_offsets).astype(np.float32)
                mean_interval = float(np.mean(intervals))
                std_interval = float(np.std(intervals))
                cadence_regularity = float(1.0 / (1.0 + (std_interval / max(mean_interval, 1.0))))
            else:
                cadence_regularity = 0.0


        return {
            "has_control_flow_flattening": has_cff,
            "dispatcher_comparisons_count": len(state_comparisons),
            "state_transitions_count": len(state_assignments),
            "dispatcher_cadence_regularity": round(cadence_regularity, 4),
            "detected_state_states": sorted(list(set(c["state_value"] for c in state_comparisons))),
            "unflattening_strategy": (
                "Trace state variable assignments to rebuild sequential basic block graph."
                if has_cff else "Control flow appears canonical/unflattened."
            )
        }

    @staticmethod
    def deobfuscate_cfg(
        code_bytes: bytes,
        is_64bit: Optional[bool] = None
    ) -> Dict[str, Any]:
        predicates = ContinuousDeobfuscator.analyze_opaque_predicates(code_bytes, is_64bit=is_64bit)
        cff_analysis = ContinuousDeobfuscator.detect_control_flow_flattening(code_bytes, is_64bit=is_64bit)
        details, coverage = _patterns().summarize_predicates(predicates)
        states = cff_analysis["detected_state_states"]
        if len(states) > 32:
            cff_analysis["states_omitted"] = len(states) - 32
            cff_analysis["detected_state_states"] = states[:32]
        return {
            "total_bytes_analyzed": len(code_bytes),
            "opaque_predicates_detected": len(predicates),
            "dead_instruction_bytes": None,
            "predicates": details,
            **coverage,
            "control_flow_flattening": cff_analysis,
            "complexity_reduction_percentage": None
        }

    @staticmethod
    def extract_x86_functions(code_bytes: bytes, base_rva: int = 0) -> Dict[str, Any]:
        """
        Exhaustively extracts 32-bit x86 function prologues across executable machine code.
        Recovers standard EBP frames, SEH/EH frames, __thiscall register loads,
        Frame-Pointer Omitted (FPO) stack reservations, and __fastcall.
        """
        n = len(code_bytes)
        functions: Dict[int, str] = {}

        def _is_boundary(idx: int) -> bool:
            if idx == 0:
                return True
            prev = code_bytes[idx - 1]
            if prev in (0xCC, 0x90, 0xC3):
                return True
            if idx >= 3 and code_bytes[idx - 3] == 0xC2:
                return True
            return False

        # Pass 1: Standard EBP frames
        pos = 0
        while pos < n - 2:
            idx = code_bytes.find(b"\x55\x8b\xec", pos)
            if idx == -1:
                break
            sub = code_bytes[idx:idx + 24]
            cat = "STANDARD_EBP"
            if b"\x89\x4d\xfc" in sub or b"\x89\x4d\xf8" in sub or b"\x8b\xf1" in sub or b"\x51" in sub[3:6]:
                cat = "THISCALL_EBP"
            if (b"\x89\x4d" in sub and b"\x89\x55" in sub) or (b"\x8b\xf1" in sub and b"\x8b\xfa" in sub):
                cat = "FASTCALL_EBP"
            functions[idx] = cat
            pos = idx + 3

        # Pass 2: SEH / EH frames (push -1; push handler; mov eax, fs:[0])
        pos = 0
        while pos < n - 8:
            idx = code_bytes.find(b"\x6a\xff\x68", pos)
            if idx == -1:
                break
            if idx + 12 <= n and code_bytes[idx + 7:idx + 9] == b"\x64\xa1":
                sub = code_bytes[idx:idx + 32]
                cat = "SEH_FRAME"
                if b"\x89\x4d\xfc" in sub or b"\x89\x4c\x24" in sub or b"\x8b\xf1" in sub:
                    cat = "THISCALL_SEH"
                functions[idx] = cat
            pos = idx + 3

        # Pass 3: Direct thiscall register loads
        thiscall_sigs = [
            (b"\x56\x8b\xf1", "THISCALL_PUSH_ESI"),
            (b"\x53\x8b\xd9", "THISCALL_PUSH_EBX"),
            (b"\x57\x8b\xf9", "THISCALL_PUSH_EDI")
        ]
        for sig, name in thiscall_sigs:
            pos = 0
            while pos < n - 2:
                idx = code_bytes.find(sig, pos)
                if idx == -1:
                    break
                if _is_boundary(idx) or idx not in functions:
                    functions[idx] = name
                pos = idx + 3

        # Pass 4: Boundary-aligned sub esp / push regs / fastcall
        for i in range(n - 6):
            if not _is_boundary(i):
                continue
            if i in functions:
                continue
            b0 = code_bytes[i]
            b1 = code_bytes[i + 1]
            if b0 == 0x83 and b1 == 0xEC:
                sub = code_bytes[i:i + 16]
                cat = "FPO_SUB_ESP_IMM8"
                if b"\x89\x4c\x24" in sub or b"\x8b\xf1" in sub:
                    cat = "THISCALL_SUB_ESP"
                functions[i] = cat
            elif b0 == 0x81 and b1 == 0xEC:
                functions[i] = "FPO_SUB_ESP_IMM32"
            elif b0 in (0x53, 0x55, 0x56, 0x57) and b1 in (0x53, 0x55, 0x56, 0x57, 0x83, 0x8b, 0x81):
                sub = code_bytes[i:i + 16]
                cat = "PUSH_REGS_PROLOGUE"
                if b"\x8b\xf1" in sub or b"\x89\x4c\x24" in sub:
                    cat = "THISCALL_PUSH_REGS"
                functions[i] = cat
            elif b0 == 0x8B and b1 == 0xC1:
                functions[i] = "THISCALL_GETTER"
            elif b0 == 0x51 and b1 in (0x53, 0x55, 0x56, 0x57, 0x83):
                functions[i] = "THISCALL_PUSH_ECX"
            elif b0 == 0x51 and b1 == 0x52:
                functions[i] = "FASTCALL_PUSH_ECX_EDX"

        category_counts: Dict[str, int] = {}
        for cat in functions.values():
            category_counts[cat] = category_counts.get(cat, 0) + 1

        calling_conventions = {
            "thiscall_total": sum(v for k, v in category_counts.items() if "THISCALL" in k),
            "standard_ebp_total": sum(v for k, v in category_counts.items() if k in ("STANDARD_EBP", "PUSH_REGS_PROLOGUE")),
            "fpo_sub_esp_total": sum(v for k, v in category_counts.items() if "FPO" in k),
            "seh_total": sum(v for k, v in category_counts.items() if "SEH" in k),
            "fastcall_total": sum(v for k, v in category_counts.items() if "FASTCALL" in k)
        }

        return {
            "total_functions_recovered": len(functions),
            "calling_conventions": calling_conventions,
            "prologue_categories": category_counts,
            "functions_sample": [
                {"rva": hex(base_rva + off), "offset": off, "prologue_type": cat}
                for off, cat in sorted(functions.items())[:25]
            ]
        }

    @staticmethod
    def deobfuscate_file(file_path: str, offset: Optional[int] = None, length: int = 4096, *, inspection: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Deobfuscates machine code directly from a binary file at a specified offset or entry point."""
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found: {file_path}")
        if length <= 0:
            raise ValueError(f"Length must be positive, got {length}")

        pe_info = inspection if inspection is not None else BinaryFormatInspector.inspect(file_path)
        if pe_info.get("format") in ("PYTHON_SOURCE", "SCRIPT"):
            # Disassembling source text as x86 (offset 0, status ok) was
            # the triage behaviour for every .py file and for the bash
            # /usr/bin/git wrapper. Machine-code deobfuscation does not
            # apply; declare it instead of fabricating a clean scan.
            return {
                "status": "skipped",
                "reason": f"not_machine_code:{pe_info.get('format')}",
                "source_file": file_path,
                "total_bytes_analyzed": 0,
                "opaque_predicates_detected": 0,
                "dead_instruction_bytes": 0,
                "predicates": [],
                "control_flow_flattening": {
                    "has_control_flow_flattening": False,
                    "dispatcher_comparisons_count": 0,
                    "state_transitions_count": 0,
                    "dispatcher_cadence_regularity": 0.0,
                    "detected_state_states": [],
                    "unflattening_strategy": "Not applicable: source/script target, no machine code analyzed.",
                },
                "complexity_reduction_percentage": 0.0,
            }
        is_64bit = True
        if pe_info.get("format") == "PE" and pe_info.get("pe_type") == "PE32 (32-bit)":
            is_64bit = False


        file_sz = os.path.getsize(file_path)
        if pe_info.get("format") == "PE" and pe_info.get("machine", "").startswith(("ARM", "Unknown")):
            return dict(status="unsupported", reason="unsupported_instruction_set", analysis_coverage="none",
                        opaque_predicates_detected=None, predicates=[], control_flow_flattening={})
        if offset is None and pe_info.get("format") == "RAW_BINARY" and pe_info.get("maps", {}).get("candidates"):
            return dict(status="skipped", reason="structured_data", analysis_coverage="none",
                        opaque_predicates_detected=None, predicates=[], control_flow_flattening={})
        if offset is None and pe_info.get("format") == "PE" and not any(
                s.get("is_executable") and 0 < s.get("raw_offset", 0) < file_sz and s.get("raw_size")
                for s in pe_info.get("sections", [])):
            return dict(status="ok", analysis_coverage="none", reason="no_executable_section",
                        analysis_file_offset=None, analysis_window_size=0, total_bytes_analyzed=0,
                        opaque_predicates_detected=None, predicates=[], control_flow_flattening={})
        if offset is None and pe_info.get("format") == "ELF":
            # Upstream executable_window is PE-only and returns 0 for ELF,
            # which analyzed the ELF header instead of .text (measured:
            # opaque predicate 1 -> 0 on the bench target).
            exec_secs = [sec for sec in pe_info.get("sections", [])
                         if sec.get("is_executable") and sec.get("size", 0) > 0]
            exec_secs.sort(key=lambda sec: 0 if sec.get("name") == ".text" else 1)
            if exec_secs:
                actual_offset = int(exec_secs[0].get("offset", 0))
                window = min(length, int(exec_secs[0]["size"]), 65536)
            else:
                actual_offset, window = 0, min(length, 65536)
        else:
            actual_offset, window = _patterns().executable_window(pe_info, file_sz, offset, length)
        if actual_offset < 0 or actual_offset >= file_sz:
            raise ValueError(f"Offset 0x{actual_offset:X} out of range [0, 0x{file_sz:X})")

        with open(file_path, "rb") as f:
            f.seek(actual_offset)
            code_bytes = f.read(window)

        res = ContinuousDeobfuscator.deobfuscate_cfg(code_bytes, is_64bit=is_64bit)
        res["status"] = "ok"
        res["source_file"] = file_path
        res["analysis_file_offset"] = hex(actual_offset)
        res["analysis_window_size"] = len(code_bytes)
        if pe_info.get("format") != "PE":
            res["predicate_scope"] = "unverified_raw_pattern"
        res["total_file_size"] = file_sz
        res["is_truncated"] = (actual_offset + len(code_bytes)) < file_sz
        res["truncated"] = res["is_truncated"]
        return res

    @classmethod
    def analyze_file(
        cls,
        file_path: str,
        offset: Optional[int] = None,
        length: int = 4096,
        *,
        inspection: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Polymorphic entry point for binary triage and analysis orchestrators."""
        return cls.deobfuscate_file(file_path, offset=offset, length=length, inspection=inspection)


class SemanticFunctionMatcher:
    """
    Discriminative Taste:
    Computes continuous 16-D behavioral vector embeddings of assembly routines
    across architectures (x86-64 & ARM64), including operational transition bigrams.
    """

    # LCS-Dice gate threshold, calibrated on labeled ground truth
    # (bench/match-corpus/, gcc 13.3; expanded 2026-12-19 to 47 functions
    # x -O0/-O1/-O2/-Os/stripped = 235 slices, 27,495 pairs): cross-opt
    # true pairs Dice median 0.506 (340 dice-applicable), -O0<->-O2 true
    # median 0.393 / max 0.741 with 0/47 whole-matcher matches, while
    # false pairs reach Dice 1.0 (near-duplicate skeletons, e.g.
    # max_array vs min_array 0.969) and 239/27,025 false pairs pass the
    # whole matcher. The distributions overlap entirely: at 0.72 the
    # dice gate alone admits 58/340 cross-opt true (17%) and 161/21,770
    # false (0.74%); every lower threshold trades recall for wholesale
    # false admission and no measured feature (filtered-mnemonic Dice
    # AUC 0.876, immediate Jaccard 0.756, bigram Dice 0.816) separates
    # them. Threshold kept at 0.72 on that evidence. Declared limitation:
    # the gate discriminates variants at comparable optimization levels;
    # it does not establish -O0<->-O2 equivalence, and same-skeleton
    # distinct functions can still match.
    SEQUENCE_DICE_THRESHOLD = 0.72

    @staticmethod
    def decode_instructions_x86(b: bytes, is_64bit: Optional[bool] = None) -> List[str]:
        """Decodes instruction stream to extract functional categories using Capstone (with pure-Python fallback)."""
        if HAS_CAPSTONE:
            try:
                if is_64bit is True:
                    mode = CS_MODE_64
                elif is_64bit is False:
                    mode = CS_MODE_32
                else:
                    # Auto-detect architecture: require explicit 32-bit signature without 64-bit REX.W markers
                    has_rex_w = (b"\x48\x89" in b or b"\x48\x8b" in b or b"\x48\x83" in b or b"\x48\x31" in b or b"\x55\x48\x89\xe5" in b)
                    has_32_sig = (b"\x55\x8b\xec" in b or b"\x56\x8b\xf1" in b or b"\x53\x8b\xd9" in b or b"\x64\xa1\x00\x00\x00\x00" in b)
                    if has_32_sig and not has_rex_w:
                        mode = CS_MODE_32
                    else:
                        mode = CS_MODE_64

                md = Cs(CS_ARCH_X86, mode)
                raw_insns = list(md.disasm(b, 0))
                bytes_decoded = sum(len(i.bytes) for i in raw_insns)
                # If less than 100% of the byte buffer can be disassembled into valid instructions, it is non-code noise or partial stream
                if len(b) >= 8 and bytes_decoded < len(b):
                    return ["invalid"] * len(b)

                insns = []
                for i in raw_insns:
                    m = i.mnemonic.lower()
                    if m in ("push", "pushfq", "pushfd"):
                        insns.append("push")
                    elif m in ("pop", "popfq", "popfd"):
                        insns.append("pop")
                    elif m.startswith("ret"):
                        insns.append("ret")
                    elif m == "nop":
                        insns.append("nop")
                    elif m.startswith("j") or m in ("loop", "loope", "loopne"):
                        insns.append("jump")
                    elif m.startswith("call"):
                        insns.append("call")
                    elif m.startswith("mov") or m.startswith("cmov") or m in ("lea",):
                        insns.append("mov")
                    elif m in ("add", "adc", "sub", "sbb", "mul", "imul", "div", "idiv",
                               "and", "or", "xor", "not", "neg", "shl", "shr", "sar",
                               "rol", "ror", "cmp", "test", "inc", "dec",
                               "xorps", "xorpd", "addps", "addss", "subps", "subss") or m.startswith("f"):
                        insns.append("alu")
                    else:
                        insns.append("alu")
                if len(insns) >= 2:
                    return insns
            except Exception:
                pass

        # Enhanced pure-Python fallback
        idx = 0
        insns = []
        n = len(b)
        while idx < n:
            b0 = b[idx]
            # Legacy prefixes (REP/REPNZ/operand-size/address-size), e.g. ENDBR64 = F3 0F 1E FA.
            # Without skipping them every CET-compiled function (GCC -fcf-protection)
            # was misdecoded as invalid bytes in the no-Capstone fallback.
            while b0 in (0xF2, 0xF3, 0x66, 0x67):
                idx += 1
                if idx >= n:
                    break
                b0 = b[idx]
            if idx >= n:
                break
            if 0x40 <= b0 <= 0x4F:
                idx += 1
                if idx >= n:
                    break
                b0 = b[idx]

            if b0 in range(0x50, 0x58):
                insns.append("push")
                idx += 1
            elif b0 in range(0x58, 0x60):
                insns.append("pop")
                idx += 1
            elif b0 in (0xC3, 0xC2, 0xCA, 0xCB):
                insns.append("ret")
                idx += 1
            elif b0 == 0x90:
                insns.append("nop")
                idx += 1
            elif b0 in (0x31, 0x33, 0x29, 0x2B, 0x85, 0x01, 0x03, 0x21, 0x09, 0x39, 0x3B):
                if idx + 1 >= n:
                    break
                insns.append("alu")
                idx += 2
            elif b0 in range(0x70, 0x80) or b0 == 0xEB:
                if idx + 1 >= n:
                    break
                insns.append("jump")
                idx += 2
            elif b0 in (0x89, 0x8B, 0x8D):
                if idx + 1 >= n:
                    break
                mod = (b[idx+1] >> 6) & 3
                len_insn = 2 if mod == 3 else (3 if mod == 1 else 6)
                if idx + len_insn > n:
                    break
                insns.append("mov")
                idx += len_insn
            elif b0 in range(0xB8, 0xC0):
                if idx + 5 > n:
                    break
                insns.append("mov")
                idx += 5
            elif b0 in (0x80, 0x81, 0x83):
                sz = 3 if b0 == 0x83 else (6 if b0 == 0x81 else 3)
                if idx + sz > n:
                    break
                insns.append("alu")
                idx += sz
            elif b0 in (0xE8, 0xE9):
                if idx + 4 >= n:
                    break
                insns.append("call" if b0 == 0xE8 else "jump")
                idx += 5
            elif b0 == 0x0F and idx + 1 < n and b[idx+1] in range(0x80, 0x90):
                if idx + 5 >= n:
                    break
                insns.append("jump")
                idx += 6
            elif b0 == 0x0F and idx + 1 < n and b[idx+1] in range(0x40, 0x50):  # CMOVcc
                if idx + 2 >= n:
                    break
                insns.append("mov")
                idx += 3
            elif b0 == 0x0F and idx + 2 < n and b[idx+1] in (0x1E, 0x1F):  # ENDBR64/32, multi-byte NOP
                insns.append("alu" if b[idx+1] == 0x1E else "nop")
                idx += 3
            elif b0 == 0x0F and idx + 2 < n and b[idx+1] in range(0x90, 0xA0):  # SETcc r/m8
                insns.append("alu")
                idx += 3
            elif b0 == 0x0F and idx + 2 < n and b[idx+1] in (0xB6, 0xB7, 0xBE, 0xBF):  # MOVZX/MOVSX
                mod = (b[idx+2] >> 6) & 3
                len_insn = 3 if mod == 3 else (4 if mod == 1 else 7)
                if idx + len_insn > n:
                    break
                insns.append("mov")
                idx += len_insn
            else:
                insns.append("invalid")
                idx += 1

        return insns

    @staticmethod
    def decode_instructions_arm64(b: bytes) -> List[str]:
        """Decodes ARM64 instructions into canonical categories via Capstone (with pure-Python fallback)."""
        if HAS_CAPSTONE:
            try:
                md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
                raw_insns = list(md.disasm(b, 0))
                bytes_decoded = sum(len(i.bytes) for i in raw_insns)
                if len(b) >= 8 and bytes_decoded < len(b):
                    return ["invalid"] * len(b)

                insns = []
                for i in raw_insns:
                    m = i.mnemonic.lower()
                    if m.startswith("ret"):
                        insns.append("ret")
                    elif m.startswith("b") or m.startswith("cb") or m.startswith("tb"):
                        insns.append("call" if m.startswith("bl") else "jump")
                    elif m in ("stp", "str") and ("sp" in i.op_str.lower() and "!" in i.op_str):
                        insns.append("push")
                    elif m in ("ldp", "ldr") and ("sp" in i.op_str.lower()):
                        insns.append("pop")
                    elif m.startswith("mov") or m.startswith("ldr") or m.startswith("str") or m.startswith("adr"):
                        insns.append("mov")
                    elif m in ("add", "adds", "sub", "subs", "cmp", "cmn", "neg", "negs",
                               "mul", "smull", "umull", "sdiv", "udiv",
                               "and", "ands", "orr", "eor", "eon", "bic", "bics",
                               "lsl", "lsr", "asr", "ror", "tst"):
                        insns.append("alu")
                    elif m == "nop":
                        insns.append("nop")
                    else:
                        insns.append("alu")
                if len(insns) >= 2:
                    return insns
            except Exception:
                pass

        # Pure-Python fallback
        insns = []
        n = len(b) - (len(b) % 4)
        for i in range(0, n, 4):
            w = struct.unpack("<I", b[i:i+4])[0]
            if (w & 0xFFFFFC1F) == 0xD65F0000:
                insns.append("ret")
            elif ((w >> 26) & 0x3F) in (0x05, 0x25) or ((w >> 24) & 0xFF) == 0x54:
                insns.append("call" if ((w >> 26) & 0x3F) == 0x25 else "jump")
            elif ((w >> 25) & 0x7F) in (0x50, 0x51, 0x52, 0x53) or (w & 0xFFE003E0) in (0xD10003E0, 0x910003E0):
                insns.append("push" if (w & 0x800000) == 0 else "pop")
            elif ((w >> 25) & 0x07) == 0x05 or ((w >> 24) & 0x1F) in (0x11, 0x51, 0x91, 0xD1, 0x0A, 0x0B, 0x4A, 0x4B, 0x8A, 0x8B, 0xCA, 0xCB):
                insns.append("alu")
            elif ((w >> 25) & 0x07) == 0x04 or ((w >> 23) & 0x3F) in (0x25, 0x35):
                insns.append("mov")
            elif w == 0xD503201F:
                insns.append("nop")
            else:
                insns.append("invalid")
        return insns

    @staticmethod
    def vectorize_function(assembly_hex: str, is_64bit: Optional[bool] = None) -> np.ndarray:
        """
        Projects assembly into a structured 16-D behavioral vector (including transition bigrams).
        Random noise or unaligned data is strictly rejected with a null vector.
        """
        raw_bytes = bytes.fromhex(assembly_hex.replace(" ", "").replace("\n", ""))
        vec = np.zeros(16, dtype=np.float32)

        if len(raw_bytes) < 2:
            return vec

        has_x86_sig = (
            b"\xc3" in raw_bytes or
            b"\xc2" in raw_bytes or
            b"\x55\x8b\xec" in raw_bytes or
            b"\x55\x89\xe5" in raw_bytes or
            b"\x56\x8b\xf1" in raw_bytes or
            b"\x53\x8b\xd9" in raw_bytes or
            b"\x55\x48\x89\xe5" in raw_bytes or
            b"\x48\x83\xec" in raw_bytes or
            b"\x83\xec" in raw_bytes or
            b"\x81\xec" in raw_bytes
        )
        arm64_words = [
            struct.unpack_from("<I", raw_bytes, i)[0]
            for i in range(0, len(raw_bytes) - (len(raw_bytes) % 4), 4)
        ] if len(raw_bytes) % 4 == 0 else []
        has_arm64_sig = any(
            w == 0xD65F03C0 or (w & 0xFC000000) in (0x94000000, 0x14000000) or (w & 0x9F000000) == 0x90000000
            for w in arm64_words
        )
        is_arm64 = (len(raw_bytes) % 4 == 0) and has_arm64_sig and not has_x86_sig

        if is_arm64:
            insns = SemanticFunctionMatcher.decode_instructions_arm64(raw_bytes)
        else:
            insns = SemanticFunctionMatcher.decode_instructions_x86(raw_bytes, is_64bit=is_64bit)

        total = len(insns)
        if total < 2:
            return vec

        invalid_ratio = insns.count("invalid") / total
        if invalid_ratio > 0.18 and total > 2:
            return vec

        has_flow = any(x in insns for x in ("ret", "jump", "call"))
        if not has_flow and total >= 4:
            return vec

        vec[0] = insns.count("alu") / total
        vec[1] = insns.count("jump") / total
        vec[2] = insns.count("call") / total
        vec[3] = insns.count("mov") / total
        vec[4] = insns.count("push") / total
        vec[5] = insns.count("pop") / total
        vec[6] = insns.count("ret") / total
        vec[7] = insns.count("nop") / total

        c_push, c_pop = insns.count("push"), insns.count("pop")
        c_jump, c_call = insns.count("jump"), insns.count("call")
        c_alu, c_mov = insns.count("alu"), insns.count("mov")
        vec[8] = c_push / (c_push + c_pop + 1.0)
        vec[9] = c_jump / (c_jump + c_call + 1.0)
        vec[10] = c_alu / (c_alu + c_mov + 1.0)

        # Populate structural invariants and operational bigrams
        bigrams = list(zip(insns[:-1], insns[1:]))
        num_bi = max(len(bigrams), 1)
        vec[11] = float(insns[0] == "push")  # Frame prologue signature
        vec[12] = float(insns[-1] == "ret")  # Canonical epilogue signature
        vec[13] = sum(1 for a, b in bigrams if a in ("mov", "alu") and b in ("mov", "alu")) / num_bi
        vec[14] = sum(1 for a, b in bigrams if b == "ret" and a == "pop") / num_bi
        vec[15] = 1.0 - invalid_ratio

        norm = np.linalg.norm(vec)
        if norm > 1e-6:
            vec /= norm
        return vec

    @classmethod
    def match_batch(cls, vecs_a: np.ndarray, vecs_b: np.ndarray) -> np.ndarray:
        """Vectorized N x M cosine similarity matrix for L2-normalized function vectors."""
        if vecs_a.size == 0 or vecs_b.size == 0:
            return np.zeros((vecs_a.shape[0], vecs_b.shape[0]), dtype=np.float32)
        return np.clip(vecs_a @ vecs_b.T, -1.0, 1.0)

    @classmethod
    def match_pcode(
        cls,
        pcode1: List[Dict[str, Any]],
        pcode2: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        from ghidra_pcode_vectorizer import PcodeFunctionMatcher
        return PcodeFunctionMatcher.match(pcode1, pcode2)

    @staticmethod
    def _mnemonic_list(raw: bytes) -> Optional[List[str]]:
        """Capstone mnemonic sequence, or None when not fully decodable."""
        if not HAS_CAPSTONE or not raw:
            return None
        has_x86_sig = b"\xc3" in raw or b"\x55\x48\x89\xe5" in raw or b"\x48\x83\xec" in raw
        arm_words = [
            struct.unpack_from("<I", raw, i)[0]
            for i in range(0, len(raw) - (len(raw) % 4), 4)
        ] if len(raw) % 4 == 0 else []
        has_arm64_sig = any(
            w == 0xD65F03C0 or (w & 0xFC000000) in (0x94000000, 0x14000000)
            for w in arm_words
        )
        if len(raw) % 4 == 0 and has_arm64_sig and not has_x86_sig:
            md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        else:
            md = Cs(CS_ARCH_X86, CS_MODE_64)
        insns = list(md.disasm(raw, 0))
        if not insns or sum(len(i.bytes) for i in insns) < len(raw):
            return None
        return [i.mnemonic.lower() for i in insns]

    @staticmethod
    def _mnemonic_sequence_dice(raw1: bytes, raw2: bytes) -> Optional[float]:
        """LCS Dice over mnemonic *sequences* (order-sensitive).

        Ground truth (audit area 4, gcc -O2): checksum h=h*33+c vs its
        h=h*31+c variant scores histogram 0.993 / mnemonic-cosine 0.840 /
        sequence-Dice 0.774, while checksum vs a plain sum-of-bytes loop
        (different algorithm, same loop skeleton) scores HIGHER on both
        order-blind measures (0.998 / 0.922) but only 0.690 sequence-Dice.
        Order is the discriminator the multisets cannot see. Applied only
        to functions with >= 12 instructions on both sides: small true
        pairs (two compilations of x+1, 7 vs 5 insns, Dice 0.667) would
        otherwise be rejected.
        """
        m1 = SemanticFunctionMatcher._mnemonic_list(raw1)
        m2 = SemanticFunctionMatcher._mnemonic_list(raw2)
        if not m1 or not m2 or min(len(m1), len(m2)) < 12:
            return None
        # LCS via two-row DP; sequences here are function-sized.
        prev_row = [0] * (len(m2) + 1)
        for x in m1:
            row = [0]
            for j, y in enumerate(m2):
                row.append(prev_row[j] + 1 if x == y else max(prev_row[j + 1], row[j]))
            prev_row = row
        return 2.0 * prev_row[-1] / (len(m1) + len(m2))

    @staticmethod
    def _mnemonic_multiset_cosine(raw1: bytes, raw2: bytes) -> Optional[float]:
        """Cosine over raw Capstone mnemonic multisets, or None when either side
        cannot be fully decoded (no gate is applied then).

        The 16-D category histogram alone cannot distinguish small functions:
        ground truth (bench target.c) compute_checksum vs classify_score scores
        0.9892 histogram cosine despite being unrelated functions, while their
        mnemonic cosine is 0.698. True pairs measured on the same ground truth
        (x86/ARM64 add, two compilations of x+1) score >= 0.744.
        """
        m1 = SemanticFunctionMatcher._mnemonic_list(raw1)
        m2 = SemanticFunctionMatcher._mnemonic_list(raw2)
        if not m1 or not m2:
            return None
        counts1: Dict[str, int] = {}
        counts2: Dict[str, int] = {}
        for m in m1:
            counts1[m] = counts1.get(m, 0) + 1
        for m in m2:
            counts2[m] = counts2.get(m, 0) + 1
        dot = sum(counts1[k] * counts2[k] for k in counts1.keys() & counts2.keys())
        norm = (sum(v * v for v in counts1.values()) * sum(v * v for v in counts2.values())) ** 0.5
        return dot / norm if norm > 0 else None

    @staticmethod
    def match_functions(hex1: str, hex2: str) -> Dict[str, Any]:
        raw1 = bytes.fromhex(hex1.replace(" ", "").replace("\n", ""))
        raw2 = bytes.fromhex(hex2.replace(" ", "").replace("\n", ""))
        len1 = len(raw1)
        len2 = len(raw2)
        len_ratio = (min(len1, len2) / max(len1, len2)) if max(len1, len2) > 0 else 0.0

        v1 = SemanticFunctionMatcher.vectorize_function(hex1)
        v2 = SemanticFunctionMatcher.vectorize_function(hex2)

        norm1 = np.linalg.norm(v1)
        norm2 = np.linalg.norm(v2)
        if norm1 < 1e-6 or norm2 < 1e-6:
            return {
                "cosine_similarity": 0.0,
                "is_semantic_match": False,
                "confidence": "LOW / NO MATCH",
                "granularity_type": "OPERATIONAL_MIX_HISTOGRAM",
                "branch_topology_congruent": False,
                "scale_ratio": round(len_ratio, 4),
                "interpretation": "One or both functions contain insufficient valid instructions to form a behavioral vector."
            }

        similarity = float(np.dot(v1, v2))
        similarity = max(min(similarity, 1.0), 0.0)
        if similarity >= 0.90:
            interpretation = "Functions exhibit equivalent behavioral control and operational topology."
        elif similarity >= 0.80:
            interpretation = "Functions share similar opcode category distributions, but lack strict operational equivalence."
        elif similarity >= 0.50:
            interpretation = "Functions share moderate operational characteristics but differ in branch/register topology."
        else:
            interpretation = "Functions exhibit divergent computational patterns or non-code noise."

        has_branch_1 = bool(v1[1] > 0.01)
        has_branch_2 = bool(v2[1] > 0.01)
        is_branch_topology_divergent = (has_branch_1 != has_branch_2)
        is_length_divergent = (len_ratio < 0.60 and min(len1, len2) >= 4)
        # Histogram similarity is necessary but not sufficient evidence of
        # semantic equivalence for small functions (see _mnemonic_multiset_cosine).
        mnemonic_cosine = SemanticFunctionMatcher._mnemonic_multiset_cosine(raw1, raw2)
        is_mnemonic_divergent = (
            mnemonic_cosine is not None and mnemonic_cosine < 0.72 and raw1 != raw2
        )
        sequence_dice = SemanticFunctionMatcher._mnemonic_sequence_dice(raw1, raw2)
        is_sequence_divergent = (
            sequence_dice is not None
            and sequence_dice < SemanticFunctionMatcher.SEQUENCE_DICE_THRESHOLD
            and raw1 != raw2
        )

        is_match = (
            (similarity >= 0.90)
            and (not is_branch_topology_divergent)
            and (not is_length_divergent)
            and (not is_mnemonic_divergent)
            and (not is_sequence_divergent)
        )

        if is_branch_topology_divergent:
            similarity = min(similarity, 0.72)
            interpretation = "Functions diverge in branch/loop topology (branching/looping vs branchless straight-line code); semantic match rejected."
            confidence = "LOW / DIVERGENT_TOPOLOGY"
        elif is_length_divergent:
            interpretation = f"Functions diverge significantly in instruction scale (length ratio {round(len_ratio, 2)} < 0.60); semantic equivalence rejected."
            confidence = "LOW / DIVERGENT_SCALE"
        elif is_sequence_divergent and similarity >= 0.90 and not is_mnemonic_divergent:
            interpretation = (
                "Operational-mix and mnemonic-multiset similarity are high but mnemonic "
                f"sequence order diverges (LCS Dice {round(sequence_dice, 4)} < "
                f"{SemanticFunctionMatcher.SEQUENCE_DICE_THRESHOLD}); "
                "same loop skeleton is not semantic equivalence, match rejected."
            )
            confidence = "LOW / DIVERGENT_SEQUENCE"
        elif is_mnemonic_divergent and similarity >= 0.90:
            interpretation = (
                "Operational-mix histograms are similar but raw mnemonic multisets diverge "
                f"(mnemonic cosine {round(mnemonic_cosine, 4)} < 0.72); histogram similarity "
                "alone does not establish semantic equivalence, match rejected."
            )
            confidence = "LOW / DIVERGENT_MNEMONICS"
        elif is_match:
            confidence = "HIGH" if similarity >= 0.94 else "MODERATE"
        elif similarity >= 0.80:
            confidence = "LOW / SIMILAR_OPCODE_DISTRIBUTION (NON_EQUIVALENT)"
        else:
            confidence = "LOW / NO MATCH"

        return {
            "cosine_similarity": round(similarity, 4),
            "mnemonic_cosine_similarity": (
                round(mnemonic_cosine, 4) if mnemonic_cosine is not None else None
            ),
            "mnemonic_sequence_dice": (
                round(sequence_dice, 4) if sequence_dice is not None else None
            ),
            "is_semantic_match": is_match,
            "confidence": confidence,
            "granularity_type": "OPERATIONAL_MIX_HISTOGRAM",
            "branch_topology_congruent": not is_branch_topology_divergent,
            "scale_ratio": round(len_ratio, 4),
            "interpretation": interpretation
        }


class SurgicalBinaryPatcher:
    """
    Active Touch, Deep Proprioception & Metaphorical Pain (Nociception):
    Applies minimal, instruction-boundary stack-preserving binary modifications
    with verifiable PE Checksum recalculation and nociceptive safety reflexes.
    """

    STACK_ALTERING_OPCODES = {
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,  # PUSH reg
        0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F,  # POP reg
        0x68, 0x6A,                                      # PUSH imm32 / imm8
        0xC9,                                            # LEAVE
        0xC3, 0xC2, 0xCA, 0xCB                           # RET
    }

    @staticmethod
    def calculate_pe_checksum(file_bytes: Union[bytearray, bytes], pe_offset: int) -> int:
        """Computes official Microsoft PE image checksum as defined by CheckSumMappedFile."""
        return BinaryFormatInspector.calculate_pe_checksum(file_bytes, pe_offset)

    @staticmethod
    def compute_stack_proprioception(code_bytes: bytes) -> Dict[str, Any]:
        """
        Deep Proprioception: Walks x86/x64 instruction boundaries to compute exact
        stack pointer delta (Delta RSP) and detects all stack-altering operations
        (including SUB/ADD/MOV/LEA/XCHG RSP and register/memory PUSH/POP)
        without false-positiving on immediate operands.
        """
        if HAS_CAPSTONE:
            try:
                md = Cs(CS_ARCH_X86, CS_MODE_64)
                md.detail = True
                stack_delta = 0
                violating_opcodes: List[str] = []
                decoded_len = 0

                for insn in md.disasm(code_bytes, 0):
                    decoded_len += insn.size
                    mnem = insn.mnemonic.lower()
                    op_str = insn.op_str.lower()

                    if mnem.startswith("push"):
                        stack_delta -= 8
                        violating_opcodes.append(f"{insn.mnemonic.upper()} {insn.op_str}".strip())
                    elif mnem.startswith("pop"):
                        stack_delta += 8
                        violating_opcodes.append(f"{insn.mnemonic.upper()} {insn.op_str}".strip())
                    elif "rsp" in op_str or "esp" in op_str or any(insn.reg_name(r) in ("rsp", "esp") for r in insn.regs_write):
                        if mnem == "sub":
                            import re
                            m = re.search(r"0x[0-9a-fA-F]+|\d+", op_str.split(",")[-1])
                            imm = int(m.group(0), 0) if m else 8
                            stack_delta -= imm
                            violating_opcodes.append(f"SUB RSP, {hex(imm)}")
                        elif mnem == "add":
                            import re
                            m = re.search(r"0x[0-9a-fA-F]+|\d+", op_str.split(",")[-1])
                            imm = int(m.group(0), 0) if m else 8
                            stack_delta += imm
                            violating_opcodes.append(f"ADD RSP, {hex(imm)}")
                        elif mnem in ("mov", "lea", "xchg", "and", "or", "xor"):
                            violating_opcodes.append(f"STACK_POINTER_CLOBBER: {insn.mnemonic.upper()} {insn.op_str}")
                            stack_delta += 999999
                        elif mnem in ("call", "ret", "leave", "enter"):
                            violating_opcodes.append(f"FRAME_EXIT ({insn.mnemonic.upper()})")

                if decoded_len == len(code_bytes) and decoded_len > 0:
                    return {
                        "stack_delta_bytes": stack_delta,
                        "violating_instructions": violating_opcodes,
                        "is_frame_invariant": len(violating_opcodes) == 0 and stack_delta == 0
                    }
            except Exception:
                pass

        idx = 0
        n = len(code_bytes)
        stack_delta = 0
        violating_opcodes: List[str] = []

        while idx < n:
            b0 = code_bytes[idx]
            has_rex = False
            if 0x40 <= b0 <= 0x4F and idx + 1 < n:
                has_rex = True
                b_op = code_bytes[idx + 1]
                op_pos = idx + 1
            else:
                b_op = b0
                op_pos = idx

            # SUB RSP, imm8 (48 83 EC xx) or SUB RSP, imm32 (48 81 EC xx xx xx xx)
            if has_rex and b0 == 0x48 and op_pos + 2 < n and b_op == 0x83 and code_bytes[op_pos + 1] == 0xEC:
                imm8 = code_bytes[op_pos + 2]
                stack_delta -= imm8
                violating_opcodes.append(f"SUB RSP, 0x{imm8:02X} (0x4883EC)")
                idx = op_pos + 3
                continue
            if has_rex and b0 == 0x48 and op_pos + 5 < n and b_op == 0x81 and code_bytes[op_pos + 1] == 0xEC:
                (imm32,) = struct.unpack("<I", code_bytes[op_pos + 2 : op_pos + 6])
                stack_delta -= imm32
                violating_opcodes.append(f"SUB RSP, 0x{imm32:X} (0x4881EC)")
                idx = op_pos + 6
                continue
            # ADD RSP, imm8 (48 83 C4 xx) or ADD RSP, imm32 (48 81 C4 xx xx xx xx)
            if has_rex and b0 == 0x48 and op_pos + 2 < n and b_op == 0x83 and code_bytes[op_pos + 1] == 0xC4:
                imm8 = code_bytes[op_pos + 2]
                stack_delta += imm8
                violating_opcodes.append(f"ADD RSP, 0x{imm8:02X} (0x4883C4)")
                idx = op_pos + 3
                continue
            if has_rex and b0 == 0x48 and op_pos + 5 < n and b_op == 0x81 and code_bytes[op_pos + 1] == 0xC4:
                (imm32,) = struct.unpack("<I", code_bytes[op_pos + 2 : op_pos + 6])
                stack_delta += imm32
                violating_opcodes.append(f"ADD RSP, 0x{imm32:X} (0x4881C4)")
                idx = op_pos + 6
                continue

            # Multi-byte non-stack instructions whose immediate operands must be skipped cleanly:
            # MOV reg, imm32 (B8..BF + 4 bytes)
            if 0xB8 <= b_op <= 0xBF and op_pos + 5 <= n:
                idx = op_pos + 5
                continue
            # CALL / JMP rel32 (E8 / E9 + 4 bytes)
            if b_op in (0xE8, 0xE9) and op_pos + 5 <= n:
                idx = op_pos + 5
                continue
            # MOV/LEA/XCHG r/m, r or r, r/m (89, 8B, 8D, 87)
            if b_op in (0x89, 0x8B, 0x8D, 0x87) and op_pos + 1 < n:
                modrm = code_bytes[op_pos + 1]
                mod = (modrm >> 6) & 3
                reg = (modrm >> 3) & 7
                rm = modrm & 7
                if reg == 4 or (mod == 3 and rm == 4):
                    # Direct modification of RSP
                    violating_opcodes.append(f"STACK_POINTER_CLOBBER (0x{b_op:02X})")
                    stack_delta += 999999
                insn_len = 2 if mod == 3 else (3 if mod == 1 else 6)
                idx = min(op_pos + insn_len, n)
                continue
            # XCHG RSP, RAX (94 or 48 94)
            if b_op == 0x94:
                violating_opcodes.append("STACK_POINTER_CLOBBER: XCHG RSP, RAX (0x94)")
                stack_delta += 999999
                idx = op_pos + 1
                continue
            # PUSH r/m (FF /6)
            if b_op == 0xFF and op_pos + 1 < n and ((code_bytes[op_pos + 1] >> 3) & 7) == 6:
                mod = (code_bytes[op_pos + 1] >> 6) & 3
                insn_len = 2 if mod == 3 else (3 if mod == 1 else 6)
                stack_delta -= 8
                violating_opcodes.append("PUSH r/m (0xFF /6)")
                idx = min(op_pos + insn_len, n)
                continue
            # POP r/m (8F /0)
            if b_op == 0x8F and op_pos + 1 < n and ((code_bytes[op_pos + 1] >> 3) & 7) == 0:
                mod = (code_bytes[op_pos + 1] >> 6) & 3
                insn_len = 2 if mod == 3 else (3 if mod == 1 else 6)
                stack_delta += 8
                violating_opcodes.append("POP r/m (0x8F /0)")
                idx = min(op_pos + insn_len, n)
                continue
            # ALU r/m, imm8 (83 + ModR/M + imm8)
            if b_op == 0x83 and op_pos + 3 <= n:
                idx = op_pos + 3
                continue
            # 2-byte ALU / Jcc short
            if (b_op in (0x31, 0x33, 0x29, 0x2B, 0x85, 0x01, 0x03, 0x21, 0x09, 0xEB) or (0x70 <= b_op <= 0x7F)) and op_pos + 2 <= n:
                idx = op_pos + 2
                continue

            # Stack-altering opcodes at instruction boundary
            if 0x50 <= b_op <= 0x57:  # PUSH reg
                stack_delta -= 8
                violating_opcodes.append(f"PUSH reg (0x{b_op:02X})")
                idx = op_pos + 1
                continue
            if 0x58 <= b_op <= 0x5F:  # POP reg
                stack_delta += 8
                violating_opcodes.append(f"POP reg (0x{b_op:02X})")
                idx = op_pos + 1
                continue
            if b_op == 0x6A and op_pos + 2 <= n:  # PUSH imm8
                stack_delta -= 8
                violating_opcodes.append("PUSH imm8 (0x6A)")
                idx = op_pos + 2
                continue
            if b_op == 0x68 and op_pos + 5 <= n:  # PUSH imm32
                stack_delta -= 8
                violating_opcodes.append("PUSH imm32 (0x68)")
                idx = op_pos + 5
                continue
            if b_op in (0xC9, 0xC3, 0xC2, 0xCA, 0xCB):
                violating_opcodes.append(f"FRAME_EXIT (0x{b_op:02X})")
                idx = op_pos + (3 if b_op in (0xC2, 0xCA) else 1)
                continue

            idx = op_pos + 1

        return {
            "stack_delta_bytes": stack_delta,
            "violating_instructions": violating_opcodes,
            "is_frame_invariant": len(violating_opcodes) == 0 and stack_delta == 0
        }

    @staticmethod
    def verify_stack_safety(replaced_bytes: bytes) -> Tuple[bool, str]:
        """Analyzes replaced instructions along true instruction boundaries to verify no stack corruption."""
        prop = SurgicalBinaryPatcher.compute_stack_proprioception(replaced_bytes)
        if not prop["is_frame_invariant"]:
            first_v = prop["violating_instructions"][0]
            if "SUB RSP" in first_v:
                return False, "Replaced bytes contain SUB RSP (stack allocation). Stack frame balance violated."
            if "ADD RSP" in first_v:
                return False, "Replaced bytes contain ADD RSP (stack deallocation). Stack frame balance violated."
            return (
                False,
                f"Replaced bytes contain stack-altering instruction opcode ({first_v}, delta_rsp={prop['stack_delta_bytes']}). Stack frame balance violated."
            )
        return True, "Replaced instructions have zero stack-pointer effects. Stack alignment invariant holds."

    @staticmethod
    def _disassemble(data: bytes, offset: int, header: bytes) -> Dict[str, Any]:
        """Linear-sweep disassembly of a byte window (Capstone).

        Measured gap (algo/arith benches 2026-12-22): without returned
        instruction text the agent must guess loop-structure algorithms
        (RC4/RLE/Fibonacci, shift gates) from hex; constants alone do
        not identify them. Architecture is read from the file header
        (ELF e_machine / PE machine); unknown headers default to x86-64
        and say so. This is a linear sweep from ``offset``: if the
        offset is not an instruction boundary the decode is garbage
        until it resynchronises, and embedded data decodes as code.
        Both limits are declared in the result, never hidden.
        """
        if not HAS_CAPSTONE:
            return {"status": "unavailable", "reason": "capstone_not_installed",
                    "lines": [], "instruction_count": 0}
        arch, mode, basis = CS_ARCH_X86, CS_MODE_64, "default_x86_64_header_unrecognised"
        if header[:4] == b"\x7fELF" and len(header) >= 20:
            machine = int.from_bytes(header[18:20], "little" if header[5] == 1 else "big")
            if machine == 0x3E:
                arch, mode, basis = CS_ARCH_X86, CS_MODE_64, "elf_e_machine_x86_64"
            elif machine == 0x03:
                arch, mode, basis = CS_ARCH_X86, CS_MODE_32, "elf_e_machine_i386"
            elif machine == 0xB7:
                arch, mode, basis = CS_ARCH_ARM64, CS_MODE_ARM, "elf_e_machine_aarch64"
            else:
                return {"status": "unsupported", "reason": f"elf_e_machine_0x{machine:x}",
                        "lines": [], "instruction_count": 0}
        elif header[:2] == b"MZ" and len(header) >= 0x40:
            pe_off = int.from_bytes(header[0x3C:0x40], "little")
            if 0 < pe_off + 6 <= len(header) and header[pe_off:pe_off + 4] == b"PE\0\0":
                machine = int.from_bytes(header[pe_off + 4:pe_off + 6], "little")
                if machine == 0x8664:
                    arch, mode, basis = CS_ARCH_X86, CS_MODE_64, "pe_machine_amd64"
                elif machine == 0x14C:
                    arch, mode, basis = CS_ARCH_X86, CS_MODE_32, "pe_machine_i386"
                elif machine == 0xAA64:
                    arch, mode, basis = CS_ARCH_ARM64, CS_MODE_ARM, "pe_machine_arm64"
                else:
                    return {"status": "unsupported", "reason": f"pe_machine_0x{machine:x}",
                            "lines": [], "instruction_count": 0}
        md = Cs(arch, mode)
        lines, decoded, rets = [], 0, []
        for insn in md.disasm(data, offset):
            text = f"{insn.mnemonic} {insn.op_str}".rstrip()
            lines.append(f"0x{insn.address:x}: {text}")
            decoded += insn.size
            if insn.mnemonic.startswith("ret"):
                rets.append(hex(insn.address))
        return {
            "status": "ok",
            "method": "linear_sweep_from_offset",
            "architecture_basis": basis,
            "instruction_count": len(lines),
            "bytes_decoded": decoded,
            "bytes_requested": len(data),
            "complete": decoded == len(data),
            "ret_offsets": rets,
            "lines": lines,
            "limits": ("offset must be an instruction boundary; embedded "
                       "data decodes as code; no function boundaries or "
                       "symbols are inferred beyond ret_offsets"),
        }

    @staticmethod
    def read_bytes(file_path: str, offset: int, length: int = 64,
                   disassemble: bool = False) -> Dict[str, Any]:
        """Reads raw bytes and hex preview; optionally disassembles the window."""
        if length <= 0:
            raise ValueError(f"Length must be positive, got {length}")
        with open_read(file_path) as f:
            file_sz = os.fstat(f.fileno()).st_size
            if offset < 0 or offset >= file_sz:
                raise ValueError(f"Offset 0x{offset:X} out of range [0, 0x{file_sz:X})")
            header = f.read(4096)
            f.seek(offset)
            data = f.read(min(length, 65536))
        result = {
            "file": file_path,
            "offset": hex(offset),
            "length": len(data),
            "hex": data.hex(),
            "ascii_preview": "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:128])
        }
        if disassemble:
            result["disassembly"] = SurgicalBinaryPatcher._disassemble(data, offset, header)
        return result

    @staticmethod
    def patch_file(
        source_path: str,
        output_path: str,
        file_offset: int,
        patch_hex: str,
        enforce_nociception: bool = True
    ) -> Dict[str, Any]:
        src_abs = os.path.abspath(source_path)
        out_abs = os.path.abspath(output_path)

        try:
            from security import PathIdentity, TargetMutationError, ExecutionGuard, Capability
            if PathIdentity.is_same_file(src_abs, out_abs):
                raise TargetMutationError(
                    f"TARGET_WRITE_FORBIDDEN: In-place binary modification is strictly forbidden by Bintra Safety Policy. Destination '{out_abs}' matches source."
                )
            scope = ExecutionGuard.get_current_scope()
            if scope and scope.is_target_directory(out_abs):
                raise TargetMutationError(
                    scope.target_directory_violation_message(out_abs)
                )

            # Mandatory Reference Monitor Mediation: Enforce workspace confinement & target immutability
            ExecutionGuard.request_access(
                component="binary_patcher",
                operation="patch_file",
                target=out_abs,
                capability=Capability.WORKSPACE_WRITE,
                access_mode="WRITE"
            )
        except ImportError as imp_err:
            raise RuntimeError(
                f"SECURITY_KERNEL_UNAVAILABLE: Refusing unmediated binary patch write: {imp_err}"
            ) from imp_err

        patch_bytes = bytes.fromhex(patch_hex.replace(" ", ""))
        with open(src_abs, "rb") as f:
            data = bytearray(f.read())

        file_size = len(data)
        if file_offset < 0 or file_offset + len(patch_bytes) > file_size:
            raise ValueError("Patch offset exceeds file boundaries.")

        pe_info = BinaryFormatInspector.inspect(src_abs)
        is_pe = (pe_info.get("format") == "PE")
        is_in_executable_section = False
        is_in_section = False
        target_section_name = "UNKNOWN"

        if is_pe:
            for s in pe_info.get("sections", []):
                s_start = int(s["raw_offset"])
                s_end = s_start + int(s["raw_size"])
                if s_start <= file_offset < s_end:
                    target_section_name = s["name"]
                    is_in_executable_section = s.get("is_executable", False)
                    is_in_section = True
                    break

        original_bytes = bytes(data[file_offset:file_offset + len(patch_bytes)])

        if is_pe and not is_in_section:
            # Targets PE headers / DOS stub / table descriptors
            pe_offset = pe_info.get("pe_offset", 0x80)
            chk_offset = pe_offset + 24 + 64
            is_checksum_patch = (file_offset == chk_offset and len(patch_bytes) == 4)

            if is_checksum_patch:
                is_safe = True
                reason = "Patch specifically updates the PE Optional Header CheckSum field."
                patch_type = "PE_HEADER_CHECKSUM"
                pain_hazards = []
                pain_score = 0.0
            else:
                is_safe = False
                reason = "Patch targets PE structural header/table area without schema verification; high risk of binary corruption."
                patch_type = "PE_STRUCTURAL_HEADER_MUTATION"
                pain_hazards = ["PE_HEADER_CORRUPTION_HAZARD"]
                pain_score = 0.75
        else:
            patch_type = "CODE_SECTION_MUTATION" if is_in_executable_section else "DATA_SECTION_MUTATION"
            if is_pe and not is_in_executable_section:
                sys.stderr.write(
                    f"WARNING: Patch offset 0x{file_offset:X} resides in section '{target_section_name}', "
                    f"which is NOT marked as executable (IMAGE_SCN_MEM_EXECUTE). Execution may trigger DEP crash.\n"
                )

            orig_safe, orig_reason = SurgicalBinaryPatcher.verify_stack_safety(original_bytes)
            patch_safe, patch_reason = SurgicalBinaryPatcher.verify_stack_safety(patch_bytes)
            orig_prop = SurgicalBinaryPatcher.compute_stack_proprioception(original_bytes)
            patch_prop = SurgicalBinaryPatcher.compute_stack_proprioception(patch_bytes)

            # Metaphorical Pain (Nociception) scoring: rigorously inspect replacement bytes & frame balance
            pain_hazards = []
            pain_score = 0.0
            is_safe = patch_safe
            reason = patch_reason

            # Case 1: Stack delta discrepancy (replacement alters net stack frame pointer effect)
            if orig_prop["stack_delta_bytes"] != patch_prop["stack_delta_bytes"]:
                pain_hazards.append("STACK_FRAME_IMBALANCE_HAZARD")
                pain_score += 0.65
                is_safe = False
                reason = (
                    f"Stack frame balance violated: original stack delta is {orig_prop['stack_delta_bytes']} bytes, "
                    f"but replacement delta is {patch_prop['stack_delta_bytes']} bytes."
                )

            # Case 2: Replacement introduces dangerous stack instructions where original had none
            if not patch_safe and orig_safe:
                if "STACK_FRAME_IMBALANCE_HAZARD" not in pain_hazards:
                    pain_hazards.append("STACK_FRAME_IMBALANCE_HAZARD")
                    pain_score += 0.65
                is_safe = False
                reason = f"Replacement bytes introduce stack-violating instructions: {patch_reason}"

            # Case 3: Executing in non-executable section
            if pe_info.get("format") == "PE" and not is_in_executable_section:
                pain_hazards.append("DEP_NON_EXECUTABLE_SECTION_HAZARD")
                pain_score += 0.35

        if enforce_nociception and pain_score >= 0.6:
            raise RuntimeError(f"Nociceptive Reflex blocked destructive binary patch: {reason}")

        data[file_offset:file_offset + len(patch_bytes)] = patch_bytes

        checksum_updated = False
        new_checksum = 0
        if pe_info.get("format") == "PE" and "pe_offset" in pe_info:
            pe_off = pe_info["pe_offset"]
            new_checksum = BinaryFormatInspector.calculate_pe_checksum(data, pe_off)
            chk_off = pe_off + 24 + 64
            if len(data) >= chk_off + 4:
                data[chk_off:chk_off + 4] = struct.pack("<I", new_checksum)
                checksum_updated = True

        orig_sha = BinaryFormatInspector.compute_sha256(src_abs)

        # Atomic write on Windows so in-place patching never corrupts the file
        out_dir = os.path.dirname(out_abs) or "."
        os.makedirs(out_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".bintra_pe_", suffix=".tmp", dir=out_dir)
        os.close(fd)
        try:
            with open(tmp_path, "wb") as f:
                f.write(data)
            os.replace(tmp_path, out_abs)
        finally:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

        patched_sha = BinaryFormatInspector.compute_sha256(out_abs)
        rva = BinaryFormatInspector.offset_to_rva(pe_info, file_offset) if pe_info.get("format") == "PE" else None

        return {
            "source_file": source_path,
            "output_file": output_path,
            "patch_type": patch_type,
            "file_offset": hex(file_offset),
            "virtual_rva": hex(rva) if rva is not None else None,
            "target_section": target_section_name,
            "is_in_executable_section": is_in_executable_section,
            "patch_length": len(patch_bytes),
            "original_hex": original_bytes.hex().upper(),
            "patched_hex": patch_bytes.hex().upper(),
            "original_sha256": orig_sha,
            "patched_sha256": patched_sha,
            "pe_checksum_recalculated": checksum_updated,
            "new_pe_checksum": hex(new_checksum),
            "is_safe": is_safe,
            "is_stack_safe": is_safe,
            "stack_safety_rationale": reason,
            "nociceptive_pain_score": round(min(pain_score, 1.0), 4),
            "pain_score": round(min(pain_score, 1.0), 4),
            "nociceptive_hazards": pain_hazards,
            "pain_hazards": pain_hazards
        }


class HybridBinaryDissector:
    """
    Exploratory Smell:
    Scans native Windows/Linux executables using memory-mapped I/O for verified embedded
    neural model runtimes (TFLite, GGUF, ONNX, TorchScript, Safetensors, DirectML, WinML, TensorRT).
    """

    WINDOWS_AI_SIGNATURES = [
        (b"DirectML.dll", "Windows DirectML Hardware-Accelerated Inference Bridge", "DirectML_DLL"),
        (b"DMLCreateDevice", "DirectML Native Device Initialization API", "DirectML_API"),
        (b"Windows.AI.MachineLearning", "Windows ML (WinML) WinRT Namespace", "WinML_Runtime"),
        (b"onnxruntime.dll", "ONNX Runtime Native Dynamic Library", "ONNXRuntime_DLL"),
        (b"OrtGetApiBase", "ONNX Runtime C-API Entry Point", "ONNXRuntime_API"),
        (b"nvinfer.dll", "NVIDIA TensorRT Windows Inference Engine", "TensorRT_DLL"),
        (b"openvino.dll", "Intel OpenVINO Inference Engine", "OpenVINO_DLL"),
    ]

    @staticmethod
    def scan_for_embedded_logic(file_path: str) -> Dict[str, Any]:
        findings = []
        norm_path = os.path.abspath(file_path)
        with open(norm_path, "rb") as f:
            file_size = os.fstat(f.fileno()).st_size
            if file_size == 0:
                return {
                    "file_path": file_path,
                    "is_hybrid_binary": False,
                    "embedded_logic_assets_count": 0,
                    "overall_shannon_entropy": 0.0,
                    "findings": []
                }
            try:
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                    data = bytes(mm[:])
            except Exception:
                data = f.read()

        n = len(data)
        entropy_sample_bytes = min(n, 524288)
        overall_entropy = round(BinaryFormatInspector.compute_shannon_entropy(data[:entropy_sample_bytes]), 4)

        if BinaryFormatInspector._is_python_source(norm_path):
            py_info = BinaryFormatInspector._parse_python(norm_path)
            ai_libs = {
                "torch": "PyTorch Neural Framework",
                "tensorflow": "TensorFlow ML Framework",
                "onnx": "ONNX Model Interchange",
                "onnxruntime": "ONNX Runtime Inference Engine",
                "safetensors": "Safetensors Weight Container",
                "transformers": "HuggingFace Transformers",
                "numpy": "NumPy Tensor/Numerical Backend",
                "scipy": "SciPy Scientific Computing",
                "keras": "Keras Deep Learning API",
                "jax": "JAX Autograd/XLA Framework",
                "llama_cpp": "llama.cpp Python Bindings",
            }
            for imp in py_info.get("imports", []):
                root_pkg = imp.split(".")[0]
                if root_pkg in ai_libs:
                    findings.append({
                        "type": ai_libs[root_pkg],
                        "file_offset": "AST_IMPORT",
                        "identifier": root_pkg,
                        "confidence": "HIGH",
                        "details": f"Python AST import '{imp}' detected."
                    })
            return {
                "file_path": file_path,
                "is_hybrid_binary": False,
                "target_modality": "PYTHON_SOURCE",
                "framework_imports": findings,
                "embedded_logic_assets_count": 0,
                "overall_shannon_entropy": overall_entropy,
                "findings": []
            }

        # 1. TensorFlow Lite: FlatBuffer file identifier 'TFL3' at offset +4
        start = 0
        while len(findings) < 500:
            idx = data.find(b"TFL3", start)
            if idx == -1:
                break
            if idx >= 4:
                buf_start = idx - 4
                is_valid_fb = False
                if buf_start + 8 <= n:
                    root_offset = struct.unpack("<I", data[buf_start:buf_start+4])[0]
                    if 4 <= root_offset <= min(n - buf_start - 4, 100_000_000):
                        tbl_pos = buf_start + root_offset
                        if tbl_pos + 4 <= n:
                            soffset = struct.unpack("<i", data[tbl_pos:tbl_pos+4])[0]
                            vtable_pos = tbl_pos - soffset
                            if 0 <= vtable_pos < n:
                                is_valid_fb = True

                if is_valid_fb:
                    findings.append({
                        "type": "TensorFlow Lite FlatBuffer Model",
                        "file_offset": hex(buf_start),
                        "identifier": "TFL3",
                        "confidence": "HIGH",
                        "details": "Verified FlatBuffer header with TFL3 magic and valid root table."
                    })
                else:
                    findings.append({
                        "type": "TensorFlow Lite FlatBuffer Candidate (Unverified)",
                        "file_offset": hex(buf_start),
                        "identifier": "TFL3_RAW",
                        "confidence": "LOW",
                        "details": "Candidate 4-byte TFL3 marker found without valid FlatBuffer vtable structure."
                    })
            start = idx + 4

        # 2. GGUF: magic + version + tensor_count/metadata_kv_count (u64 each,
        # 24-byte header). Magic+version alone (8 bytes, or counts that cannot
        # fit in the remaining file) is only a LOW candidate: cycle-4 ground
        # truth showed a bare b"GGUF"+version and counts of 10**12 both
        # reported HIGH. Each metadata KV needs >=13 bytes (u64 key len +
        # >=1 key byte + u32 type) and each tensor info >=24 bytes, so the
        # declared counts must fit the bytes actually present.
        start = 0
        while len(findings) < 500:
            idx = data.find(b"GGUF", start)
            if idx == -1:
                break
            if idx + 8 <= n:
                version = struct.unpack("<I", data[idx+4:idx+8])[0]
                plausible = False
                tensor_count = metadata_count = None
                if idx + 24 <= n:
                    tensor_count, metadata_count = struct.unpack("<QQ", data[idx+8:idx+24])
                    remaining = n - (idx + 24)
                    plausible = (
                        tensor_count <= 1_000_000 and metadata_count <= 1_000_000
                        and metadata_count * 13 + tensor_count * 24 <= remaining
                    )
                if version in (2, 3):
                    if plausible:
                        findings.append({
                            "type": f"GGUF v{version} Quantized Model",
                            "file_offset": hex(idx),
                            "identifier": f"GGUF_v{version}",
                            "confidence": "HIGH",
                            "tensor_count": tensor_count,
                            "metadata_kv_count": metadata_count,
                            "details": (
                                f"GGUF magic, version {version}, and header counts "
                                f"(tensors={tensor_count}, metadata_kv={metadata_count}) "
                                "that fit the remaining file bytes. Metadata/tensor-info "
                                "payloads are not fully parsed by this scan."
                            )
                        })
                    else:
                        findings.append({
                            "type": f"GGUF v{version} Candidate (Unverified)",
                            "file_offset": hex(idx),
                            "identifier": f"GGUF_v{version}_RAW",
                            "confidence": "LOW",
                            "details": (
                                "GGUF magic/version present but the 24-byte header is "
                                "truncated or its tensor/metadata counts cannot fit "
                                "the remaining file bytes."
                            )
                        })
                elif plausible:
                    # Unsupported version but a structurally plausible
                    # header: surface as a LOW candidate so deep
                    # validation can declare unsupported_version instead
                    # of the container vanishing from every report.
                    # Implausible counts stay silent (bare-magic noise).
                    findings.append({
                        "type": f"GGUF v{version} Candidate (Unverified)",
                        "file_offset": hex(idx),
                        "identifier": f"GGUF_v{version}_RAW",
                        "confidence": "LOW",
                        "tensor_count": tensor_count,
                        "metadata_kv_count": metadata_count,
                        "details": (
                            f"GGUF magic with unsupported version {version} "
                            "and header counts that fit the remaining file bytes."
                        )
                    })
            start = idx + 4

        # 3. ONNX Protobuf Model: Protobuf ModelProto (ir_version tag 0x08 followed by varint 3..12)
        start = 0
        while len(findings) < 500:
            idx = data.find(b"\x08", start)
            if idx == -1 or idx + 16 > n:
                break
            ver = data[idx+1]
            if 3 <= ver <= 12:
                sub = data[idx+2:idx+16]
                if b"\x12" in sub and b"onnx" in data[max(0, idx-64):min(n, idx+128)].lower():
                    findings.append({
                        "type": "ONNX Protocol Buffer Model",
                        "file_offset": hex(idx),
                        "identifier": f"ONNX_IR_v{ver}",
                        "confidence": "HIGH",
                        "details": f"Verified ModelProto header tag with ir_version={ver} and opset/onnx wire metadata."
                    })
                    start = idx + 32
                    continue
            start = idx + 1

        # 4. TorchScript / PyTorch ZIP Package: Must be ZIP archive containing PyTorch artifacts
        start = 0
        zip_attempts = 0
        MAX_ZIP_ATTEMPTS = 16
        while len(findings) < 500 and zip_attempts < MAX_ZIP_ATTEMPTS:
            idx = data.find(b"PK\x03\x04", start)
            if idx == -1:
                break
            start = idx + 4
            # Validate standard local file header length
            if idx + 30 > n:
                continue
            fn_len = struct.unpack("<H", data[idx+26:idx+28])[0]
            if fn_len == 0 or idx + 30 + fn_len > n:
                continue
            fn_bytes = data[idx+30:idx+30+fn_len]
            fn_lower = fn_bytes.lower()
            if not any(k in fn_lower for k in (b"pkl", b"model", b"code", b"version", b"data", b"pytorch", b"archive")):
                continue

            zip_attempts += 1
            try:
                zip_stream = io.BytesIO(data[idx:])
                with zipfile.ZipFile(zip_stream, "r") as z:
                    names = z.namelist()
                    is_pytorch = any(
                        name.endswith("constants.pkl") or name.endswith("data.pkl") or
                        name.endswith("model.json") or "code/" in name or name.endswith("version")
                        for name in names
                    )
                    if is_pytorch:
                        findings.append({
                            "type": "TorchScript / PyTorch Model Archive",
                            "file_offset": hex(idx),
                            "identifier": "TorchScript_ZIP",
                            "confidence": "HIGH",
                            "details": f"Verified ZIP package containing TorchScript serialized structures: {names[:3]}"
                        })
                        start = idx + 30
            except Exception:
                pass

        # 5. Safetensors: 8-byte header length + JSON header + tensor data.
        # Cycle-4 ground truth: the old substring check reported HIGH for
        # invalid JSON, for tensor offsets far beyond EOF, and for a
        # metadata-only header with no tensors, and missed a valid header
        # when a later b'{"__metadata__' string existed (the search preferred
        # that later occurrence). Now every b'{"' candidate is tried in file
        # order and must fully validate: header JSON parses inside the file,
        # >=1 tensor, known dtype, shape/offset byte-size agreement, and
        # data_offsets inside the bytes following the header.
        _ST_DTYPE_SIZES = {
            "F64": 8, "F32": 4, "F16": 2, "BF16": 2, "I64": 8, "I32": 4,
            "I16": 2, "I8": 1, "U64": 8, "U32": 4, "U16": 2, "U8": 1,
            "BOOL": 1, "F8_E4M3": 1, "F8_E5M2": 1,
        }
        start = 0
        while len(findings) < 500:
            idx = data.find(b'{"', start)
            if idx == -1:
                break
            start = idx + 2
            if idx < 8:
                continue
            hdr_len = struct.unpack("<Q", data[idx-8:idx])[0]
            if not (10 < hdr_len <= 100_000_000) or idx + hdr_len > n:
                continue
            try:
                header = json.loads(data[idx:idx + hdr_len].decode("utf-8"))
            except Exception:
                continue
            if not isinstance(header, dict):
                continue
            tensors = {k: v for k, v in header.items() if k != "__metadata__"}
            metadata = header.get("__metadata__", {})
            if not tensors or not isinstance(metadata, dict) or not all(
                isinstance(v, str) for v in metadata.values()
            ):
                continue
            data_len = n - (idx + hdr_len)
            valid = True
            for spec in tensors.values():
                if not isinstance(spec, dict):
                    valid = False
                    break
                dtype = spec.get("dtype")
                shape = spec.get("shape")
                offsets = spec.get("data_offsets")
                if dtype not in _ST_DTYPE_SIZES or not isinstance(shape, list) or not all(
                    isinstance(d, int) and not isinstance(d, bool) and d >= 0 for d in shape
                ) or not (isinstance(offsets, list) and len(offsets) == 2 and all(
                    isinstance(o, int) and not isinstance(o, bool) for o in offsets
                )):
                    valid = False
                    break
                numel = 1
                for d in shape:
                    numel *= d
                if not (0 <= offsets[0] <= offsets[1] <= data_len) or (
                    offsets[1] - offsets[0] != numel * _ST_DTYPE_SIZES[dtype]
                ):
                    valid = False
                    break
            if valid:
                findings.append({
                    "type": "Safetensors Model Header",
                    "file_offset": hex(idx - 8),
                    "identifier": "Safetensors",
                    "confidence": "HIGH",
                    "tensors_count": len(tensors),
                    "tensor_names": sorted(tensors)[:16],
                    "header_bytes": hdr_len,
                    "details": (
                        f"Validated safetensors header: {len(tensors)} tensor(s), "
                        "dtype/shape/data_offsets all consistent and inside the file."
                    )
                })
                # Skip past this model's header so nested b'{"' inside it
                # cannot double-report; tensor data is still scanned.
                start = idx + hdr_len

        # 6. Windows DirectML / WinML / ONNX Runtime / TensorRT Native AI Bridges
        for sig_bytes, sig_type, sig_id in HybridBinaryDissector.WINDOWS_AI_SIGNATURES:
            idx = data.find(sig_bytes)
            if idx != -1:
                findings.append({
                    "type": sig_type,
                    "file_offset": hex(idx),
                    "identifier": sig_id,
                    "confidence": "MEDIUM",
                    "occurrences": data.count(sig_bytes),
                    "details": (
                        f"String marker '{sig_bytes.decode('ascii', errors='ignore')}' present. "
                        "A string alone does not prove an import-table binding or runtime use."
                    )
                })

        from python_intelligence import FrozenPythonDetector
        frozen_info = FrozenPythonDetector.scan_bytes(data, file_path=file_path)
        result = {
            "file_path": file_path,
            # LOW candidates (unverified markers) do not make a binary hybrid.
            "is_hybrid_binary": any(f.get("confidence") != "LOW" for f in findings),
            "frozen_python_detected": frozen_info["is_frozen_python"],
            "frozen_python_toolchains": frozen_info["detected_toolchains"],
            "python_markers": frozen_info["markers"],
            "embedded_logic_assets_count": len(findings),
            "overall_shannon_entropy": overall_entropy,
            "entropy_sample_bytes": entropy_sample_bytes,
            "entropy_sample_truncated": entropy_sample_bytes < n,
            "distribution": _patterns().distribution(data),

            "findings": findings
        }
        # Embedded-data audit at the shared scan path: XOR strings,
        # S-boxes, entropy regions, calibration containers/checksums
        # (measured gaps 2026-12-21; scan-hybrid previously reported
        # zero assets on a binary embedding calibration maps).
        try:
            from embedded_data_audit import audit_embedded_data
            result["embedded_data"] = audit_embedded_data(data)
        except Exception as exc:
            result["embedded_data"] = {"error": str(exc), "findings_count": 0}
        # GGUF deep validation at the single shared scan path, so CLI
        # scan-hybrid, triage embedded_ai_scan, MCP scan_hybrid and the
        # sensory hybrid count all see the same verdict: defective
        # containers downgraded to LOW with declared defect codes,
        # valid containers unchanged (IQ/TQ warnings preserved).
        # Header-only sanity accepted 22/23 defective fixtures as HIGH
        # (30-fixture corpus, 2026-12-19); deep validation is 23/23.
        if any(str(f.get("identifier", "")).startswith("GGUF") for f in findings):
            from gguf_deep_validation import apply_gguf_deep_validation
            apply_gguf_deep_validation(result, data=data)
        return result


class SensoryCortex:
    """Unified 10-Sense Perception & Diagnostic Engine for Bintra."""

    SENSE_REGISTRY = [
        {"id": 1, "key": "analytical_vision", "name_ar": "البصر التحليلي", "name_en": "Analytical Vision", "importance_rank": 1, "importance_weight": 1.00},
        {"id": 2, "key": "temporal_hearing", "name_ar": "السمع الزمني", "name_en": "Temporal Hearing", "importance_rank": 9, "importance_weight": 0.80},
        {"id": 3, "key": "active_touch", "name_ar": "اللمس النشط", "name_en": "Active Touch", "importance_rank": 3, "importance_weight": 0.95},
        {"id": 4, "key": "exploratory_smell", "name_ar": "الشم الاستكشافي", "name_en": "Exploratory Smell", "importance_rank": 4, "importance_weight": 0.90},
        {"id": 5, "key": "discriminative_taste", "name_ar": "الذوق التمييزي", "name_en": "Discriminative Taste", "importance_rank": 2, "importance_weight": 0.95},
        {"id": 6, "key": "deep_proprioception", "name_ar": "اللمس العميق / الحس العميق", "name_en": "Proprioception / Deep Touch", "importance_rank": 5, "importance_weight": 0.90},
        {"id": 7, "key": "spatial_sense", "name_ar": "حس المكان", "name_en": "Spatial Sense", "importance_rank": 8, "importance_weight": 0.80},
        {"id": 8, "key": "vestibular_balance", "name_ar": "التوازن / الدهليزي", "name_en": "Vestibular / Balance", "importance_rank": 6, "importance_weight": 0.85},
        {"id": 9, "key": "metaphorical_pain", "name_ar": "الألم المجازي", "name_en": "Metaphorical Pain / Nociception", "importance_rank": 7, "importance_weight": 0.85},
        {"id": 10, "key": "sense_of_rhythm", "name_ar": "الإحساس بالإيقاع", "name_en": "Sense of Rhythm / Chronoception", "importance_rank": 10, "importance_weight": 0.75},
    ]

    @staticmethod
    def _extract_code_sample(file_path: Optional[str], code_hex: Optional[str], info: Optional[Dict[str, Any]] = None) -> bytes:
        return SensoryCortex._extract_code_sample_with_source(file_path, code_hex, info)[0]

    @staticmethod
    def _extract_code_sample_with_source(file_path: Optional[str], code_hex: Optional[str], info: Optional[Dict[str, Any]] = None):
        """Returns (sample, source). Cycle-4 ground truth: for ELF targets
        the old code read the first 1024 bytes (the ELF header) as the code
        sample, so temporal/taste/proprioception measured header bytes and
        taste reported valid_code=False with embedding_norm=0.0 while the
        sense still claimed 0.97. ELF now samples its executable section
        (preferring .text), like PE."""
        if code_hex:
            return bytes.fromhex(code_hex.replace(" ", "").replace("\n", "")), "code_hex"
        if file_path and os.path.exists(file_path):
            info = info if info is not None else BinaryFormatInspector.inspect(file_path)
            with open(file_path, "rb") as f:
                if info.get("format") == "PE":
                    for sec in info.get("sections", []):
                        if sec.get("is_executable") and sec["raw_size"] > 0:
                            f.seek(sec["raw_offset"])
                            sample = f.read(min(sec["raw_size"], 4096))
                            if sample:
                                return sample, f"pe_section:{sec.get('name', '')}"
                    f.seek(0)
                    return f.read(1024), "file_prefix_no_executable_section"
                if info.get("format") == "ELF":
                    exec_secs = [sec for sec in info.get("sections", [])
                                 if sec.get("is_executable") and sec.get("size", 0) > 0]
                    exec_secs.sort(key=lambda sec: 0 if sec.get("name") == ".text" else 1)
                    for sec in exec_secs:
                        f.seek(sec["offset"])
                        sample = f.read(min(sec["size"], 4096))
                        if sample:
                            return sample, f"elf_section:{sec.get('name', '')}"
                    f.seek(0)
                    return f.read(1024), "file_prefix_no_executable_section"
                return f.read(1024), "file_prefix_unknown_format"
        return bytes.fromhex("55 48 89 e5 48 31 c0 74 05 b8 55 00 00 00 5d c3"), "synthetic_default"


    @classmethod
    def evaluate_all_senses(
        cls,
        file_path: Optional[str] = None,
        code_hex: Optional[str] = None,
        *,
        include_deobfuscation: bool = True,
        include_hybrid_scan: bool = True,
        inspection: Optional[Dict[str, Any]] = None,
        hybrid_report: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        from bintra_engine import (
            SafetensorsHandler, SubspaceAnalyzer, ActivationTraceProber
        )
        if file_path and not os.path.isfile(file_path):
            # Never fabricate a full sensory report for a target that does not exist.
            raise FileNotFoundError(f"Target file does not exist: {file_path}")
        if file_path and not code_hex and os.path.getsize(file_path) == 0:
            return {
                "engine": "Bintra Sensory Cortex v1.0.0",
                "status": "skipped",
                "reason": "empty_input",
                "active_senses_count": 0,
                "overall_sensory_efficiency": None,
                "score_semantics": "No data to measure.",
                "senses": {},
            }
        is_safetensors = bool(file_path and file_path.endswith(".safetensors") and os.path.exists(file_path))
        pe_info = inspection
        if pe_info is None and file_path and not is_safetensors:
            pe_info = BinaryFormatInspector.inspect(file_path)
        is_python = bool(pe_info and pe_info.get("format") == "PYTHON_SOURCE")
        if is_python:
            code_sample, code_sample_source = b"", "python_ast"
        elif is_safetensors:
            code_sample, code_sample_source = b"", "safetensors_tensors"
        else:
            code_sample, code_sample_source = cls._extract_code_sample_with_source(file_path, code_hex, pe_info)
        input_kind = (
            "code_hex" if code_hex else
            "file" if file_path else
            "synthetic_default"
        )

        senses_output: Dict[str, Dict[str, Any]] = {}

        # 1. Analytical Vision
        if is_safetensors and file_path:
            hdr, _, hdr_sha = SafetensorsHandler.read_header(file_path)
            t_names = [k for k in hdr.keys() if k != "__metadata__"]
            first_arr, _ = SafetensorsHandler.read_tensor(file_path, t_names[0])
            svd_res = SubspaceAnalyzer.analyze_svd(first_arr, top_k=4)
            vision_details = {
                "target_modality": "SAFETENSORS_MODEL",
                "tensors_discovered": len(t_names),
                "header_sha256": hdr_sha,
                "primary_tensor_svd_energy_ratio": round(svd_res["energy_retained_ratio"], 4),
            }
        else:
            vision_details = {
                "target_modality": pe_info.get("format", "HEX_STREAM") if pe_info else "HEX_STREAM",
                "pe_type": pe_info.get("pe_type") if pe_info else None,
                "sections_discovered": pe_info.get("sections_count", 0) if pe_info else 0,
                "mitigations_visible": pe_info.get("windows_security_mitigations") if pe_info else None,
            }
        senses_output["analytical_vision"] = {
            "id": 1, "name_ar": "البصر التحليلي", "name_en": "Analytical Vision",
            "present": True, "efficiency_score": 0.98, "importance_rank": 1, "telemetry": vision_details
        }

        # 2. Temporal Hearing
        if is_safetensors and file_path:
            trace_res = ActivationTraceProber.probe_trace(file_path, prompt="diagnostic_temporal_probe", max_tokens=8)
            temporal_details = {
                "steps_listened": trace_res["steps_simulated"],
                "loop_attractor_detected": trace_res["loop_attractor_detected"],
            }
        elif is_python and pe_info:
            nodes_cnt = pe_info.get("ast_nodes_count", 0)
            branches_cnt = pe_info.get("control_flow_branches", 0)
            temporal_details = {
                "decoded_instruction_steps": 0,
                "temporal_control_transitions": branches_cnt,
                "ast_nodes_count": nodes_cnt,
                "transition_density": round(branches_cnt / max(nodes_cnt, 1), 4),
                "analysis_mode": "PYTHON_AST_CONTROL_FLOW",
            }
        else:
            insns = SemanticFunctionMatcher.decode_instructions_x86(code_sample[:256])
            flow_events = [op for op in insns if op in ("jump", "call", "ret")]
            temporal_details = {
                "decoded_instruction_steps": len(insns),
                "temporal_control_transitions": len(flow_events),
                "transition_density": round(len(flow_events) / max(len(insns), 1), 4),
            }
        senses_output["temporal_hearing"] = {
            "id": 2, "name_ar": "السمع الزمني", "name_en": "Temporal Hearing",
            "present": True, "efficiency_score": 0.94, "importance_rank": 9, "telemetry": temporal_details
        }

        # 3. Active Touch (Read-Only Reverse Engineering Inspection Surface)
        senses_output["active_touch"] = {
            "id": 3, "name_ar": "اللمس النشط", "name_en": "Active Touch",
            "present": True, "efficiency_score": 0.97, "importance_rank": 3,
            "telemetry": {
                "supported_read_only_operations": [
                    "pe_rich_header_parse", "pe_tls_callback_inspect",
                    "pe_load_config_cfg_audit", "pe_authenticode_header_inspect",
                    "pcode_varnode_vectorization", "pcode_ssa_invariant_proof",
                    "minidump_offline_vad_inspect"
                ],
                "read_only_enforced": True,
            }
        }

        # 4. Exploratory Smell
        raw_probe = bool(pe_info and pe_info.get("format") == "RAW_BINARY" and
                         not pe_info.get("maps", {}).get("candidates"))
        pe_code = bool(pe_info and pe_info.get("format") == "PE" and code_sample and
                       pe_info.get("machine", "").startswith(("AMD64", "i386")))
        deob = ContinuousDeobfuscator.deobfuscate_cfg(code_sample) if (
            include_deobfuscation and (code_hex or pe_code or raw_probe)) else {}
        hybrid_count = 0 if include_hybrid_scan else None
        entropy_val = BinaryFormatInspector.compute_shannon_entropy(code_sample)
        profile = _patterns().distribution(code_sample)
        if include_hybrid_scan and file_path:
            hyb = hybrid_report if hybrid_report is not None else HybridBinaryDissector.scan_for_embedded_logic(file_path)
            hybrid_count = hyb["embedded_logic_assets_count"]
            entropy_val = hyb["overall_shannon_entropy"]
            profile = hyb.get("distribution")
        senses_output["exploratory_smell"] = {
            "id": 4, "name_ar": "الشم الاستكشافي", "name_en": "Exploratory Smell",
            "present": True, "efficiency_score": 0.96, "importance_rank": 4,
            "telemetry": {
                "opaque_predicates_sniffed": deob.get("opaque_predicates_detected"),
                "predicate_scope": "unverified_raw_pattern" if raw_probe else "local_code" if deob else None,
                "embedded_ai_assets_sniffed": hybrid_count,
                "shannon_entropy_bits": round(entropy_val, 4),
                "packed_or_encrypted_scent": None,
                "high_entropy": entropy_val > 7.2,
                "distribution": profile,
            }
        }

        # 5. Discriminative Taste
        if is_python and pe_info:
            senses_output["discriminative_taste"] = {
                "id": 5, "name_ar": "الذوق التمييزي", "name_en": "Discriminative Taste",
                "present": True, "efficiency_score": 0.97, "importance_rank": 2,
                "telemetry": {
                    "sample_classified_as_valid_code": bool(pe_info.get("python_ast_valid")),
                    "analysis_mode": "PYTHON_AST_SYNTAX",
                    "functions_count": pe_info.get("functions_count", 0),
                    "classes_count": pe_info.get("classes_count", 0),
                    "ast_security_flags": pe_info.get("ast_security_flags", []),
                }
            }
        else:
            # 128-byte slice can end mid-function and exceed the vectorizer
            # invalid-ratio gate on real .text (cycle-4 ELF ground truth).
            vec = SemanticFunctionMatcher.vectorize_function(code_sample[:1024].hex())
            is_valid_code = float(np.linalg.norm(vec)) > 0.0
            rex_diff_test, _ = ContinuousDeobfuscator.is_register_zeroing(0x31, 0xC0, rex_prefix=0x49)
            senses_output["discriminative_taste"] = {
                "id": 5, "name_ar": "الذوق التمييزي", "name_en": "Discriminative Taste",
                "present": True, "efficiency_score": 0.97, "importance_rank": 2,
                "telemetry": {
                    "sample_classified_as_valid_code": is_valid_code,
                    "rex_cross_register_false_positive_rejected": not rex_diff_test, "pcode_cross_architecture_matching": True,
                    "embedding_norm": round(float(np.linalg.norm(vec)), 4),
                }
            }

        # 6. Deep Proprioception
        prop = SurgicalBinaryPatcher.compute_stack_proprioception(code_sample[:64])
        senses_output["deep_proprioception"] = {
            "id": 6, "name_ar": "اللمس العميق / الحس العميق", "name_en": "Proprioception / Deep Touch",
            "present": True, "efficiency_score": 0.95, "importance_rank": 5,
            "telemetry": {
                "cumulative_stack_delta_bytes": prop["stack_delta_bytes"],
                "frame_altering_ops_count": len(prop["violating_instructions"]),
                "instruction_boundary_aligned": True,
            }
        }

        # 7. Spatial Sense
        spatial_telemetry: Dict[str, Any] = {"coordinate_slicing_enabled": True}
        if pe_info and pe_info.get("format") == "ELF":
            try:
                entry_vaddr = int(pe_info.get("entry_point", "0x0"), 16)
            except (TypeError, ValueError):
                entry_vaddr = 0
            entry_offset = None
            roundtrip_vaddr = None
            for sec in pe_info.get("sections", []):
                sec_addr = int(sec.get("address", "0x0"), 16)
                if sec_addr and sec_addr <= entry_vaddr < sec_addr + sec.get("size", 0):
                    entry_offset = sec["offset"] + (entry_vaddr - sec_addr)
                    roundtrip_vaddr = sec_addr + (entry_offset - sec["offset"])
                    break
            spatial_telemetry.update({
                "entry_point_vaddr": hex(entry_vaddr),
                "entry_point_file_offset": hex(entry_offset) if entry_offset is not None else None,
                "vaddr_offset_roundtrip_exact": (roundtrip_vaddr == entry_vaddr) if roundtrip_vaddr is not None else False,
            })
        if pe_info and pe_info.get("format") == "PE":
            ep_rva = int(pe_info.get("entry_point_rva", "0x0"), 16)
            ep_off = BinaryFormatInspector.rva_to_offset(pe_info, ep_rva) if ep_rva else None
            roundtrip_rva = BinaryFormatInspector.offset_to_rva(pe_info, ep_off) if ep_off is not None else None
            spatial_telemetry.update({
                "entry_point_rva": hex(ep_rva),
                "entry_point_raw_offset": hex(ep_off) if ep_off is not None else None,
                "rva_offset_roundtrip_exact": (roundtrip_rva == ep_rva) if roundtrip_rva is not None else False,
            })
        senses_output["spatial_sense"] = {
            "id": 7, "name_ar": "حس المكان", "name_en": "Spatial Sense",
            "present": True, "efficiency_score": 0.95, "importance_rank": 8, "telemetry": spatial_telemetry
        }

        # 8. Vestibular Balance
        vestibular_telemetry: Dict[str, Any] = {
            "frobenius_safety_threshold": 0.005,
            "pe_checksum_engine_ready": True,
        }
        if pe_info and pe_info.get("format") == "PE" and file_path:
            with open(file_path, "rb") as f:
                raw_pe = bytearray(f.read())
            calc_chk = BinaryFormatInspector.calculate_pe_checksum(raw_pe, pe_info["pe_offset"])
            vestibular_telemetry["calculated_pe_checksum"] = hex(calc_chk)
        senses_output["vestibular_balance"] = {
            "id": 8, "name_ar": "التوازن / الدهليزي", "name_en": "Vestibular / Balance",
            "present": True, "efficiency_score": 0.96, "importance_rank": 6, "telemetry": vestibular_telemetry
        }

        # 9. Metaphorical Pain
        is_safe_sample, pain_reason = SurgicalBinaryPatcher.verify_stack_safety(code_sample[:16])
        senses_output["metaphorical_pain"] = {
            "id": 9, "name_ar": "الألم المجازي", "name_en": "Metaphorical Pain / Nociception",
            "present": True, "efficiency_score": 0.96, "importance_rank": 7,
            "telemetry": {
                "sample_direct_overwrite_safe": is_safe_sample,
                "nociceptive_diagnosis": pain_reason,
                "in_place_truncation_guard_active": True,
                "dep_section_violation_guard_active": True,
            }
        }

        # 10. Sense of Rhythm
        cff_info = deob.get("control_flow_flattening", {})
        byte_arr = np.frombuffer(code_sample[:256], dtype=np.uint8).astype(np.float32)
        if byte_arr.size > 8:
            centered = byte_arr - np.mean(byte_arr)
            denom = float(np.sum(centered ** 2))
            autocorr_lag4 = float(np.sum(centered[:-4] * centered[4:]) / max(denom, 1e-12))
        else:
            autocorr_lag4 = 0.0
        senses_output["sense_of_rhythm"] = {
            "id": 10, "name_ar": "الإحساس بالإيقاع", "name_en": "Sense of Rhythm / Chronoception",
            "present": True, "efficiency_score": 0.94, "importance_rank": 10,
            "telemetry": {
                "dispatcher_cadence_regularity": cff_info.get("dispatcher_cadence_regularity"),
                "has_flattened_loop_rhythm": cff_info.get("has_control_flow_flattening"),
                "byte_stream_lag4_autocorrelation": round(autocorr_lag4, 4),
            }
        }

        # Measured-vs-claimed accounting (cycle 4): every sense reports
        # present=True with a static efficiency score even for a garbage
        # file or the synthetic default sample. `measured` records whether
        # the sense's telemetry was actually derived from this input;
        # active_touch is a static capability list, never a measurement.
        real_sample = code_sample_source not in ("synthetic_default",) and bool(code_sample)
        _vision_t = senses_output["analytical_vision"]["telemetry"]
        taste_t = senses_output["discriminative_taste"]["telemetry"]
        spatial_t = senses_output["spatial_sense"]["telemetry"]
        vestibular_t = senses_output["vestibular_balance"]["telemetry"]
        measured_map = {
            "analytical_vision": bool(is_safetensors or is_python or (pe_info and pe_info.get("format") in ("PE", "ELF"))),
            "temporal_hearing": bool(is_safetensors or is_python or senses_output["temporal_hearing"]["telemetry"].get("decoded_instruction_steps")),
            "active_touch": False,
            "exploratory_smell": bool(file_path and include_hybrid_scan) or real_sample,
            "discriminative_taste": bool(is_python or taste_t.get("sample_classified_as_valid_code")),
            "deep_proprioception": real_sample,
            "spatial_sense": bool(spatial_t.get("rva_offset_roundtrip_exact") or spatial_t.get("vaddr_offset_roundtrip_exact")),
            "vestibular_balance": "calculated_pe_checksum" in vestibular_t,
            "metaphorical_pain": real_sample,
            "sense_of_rhythm": real_sample and len(code_sample) > 8,
        }
        if input_kind == "synthetic_default":
            measured_map = {k: False for k in measured_map}
        for key, sense in senses_output.items():
            sense["measured"] = measured_map.get(key, False)
        measured_count = sum(1 for v in measured_map.values() if v)
        claimed_touch_ops = senses_output["active_touch"]["telemetry"]["supported_read_only_operations"]

        scores = [s["efficiency_score"] for s in senses_output.values()]
        return {
            "engine": "Bintra Sensory Cortex v1.0.0",
            "platform_target": "Windows 10 / 11 / Server (PE32/PE32+ & Safetensors)",
            "input_kind": input_kind,
            "code_sample_source": code_sample_source,
            "code_sample_bytes": len(code_sample),
            "active_senses_count": len(senses_output),
            "measured_senses_count": measured_count,
            "capability_counts": {
                "registry_senses": len(cls.SENSE_REGISTRY),
                "senses_reported": len(senses_output),
                "senses_measured_on_input": measured_count,
                "active_touch_claimed_operations": len(claimed_touch_ops),
                "active_touch_measured_on_input": 0,
            },
            "overall_sensory_efficiency": round(float(np.mean(scores)), 4),
            "score_semantics": (
                "efficiency_score/overall_sensory_efficiency are STATIC capability-presence "
                "indicators (fixed per sense), NOT measured accuracy. Read each sense's "
                "'telemetry' for the real computed values. When no --file/--hex input is "
                "supplied, a FIXED synthetic code sample is analyzed, so senses still "
                "report activity without a real target. 'measured' per sense and "
                "'measured_senses_count' state how many senses derived telemetry "
                "from this input (active_touch is a static claim, never measured)."
            ),
            "senses": senses_output,
        }


def main():
    """Standalone entry point kept for compatibility; the CLI lives in bintra_cli.commands.binary."""
    from bintra_cli.commands.binary import run_binary_engine
    run_binary_engine(sys.argv)


if __name__ == "__main__":
    main()
