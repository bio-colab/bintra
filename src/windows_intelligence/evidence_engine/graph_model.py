import re
# -*- coding: utf-8 -*-
"""
Formal Evidence Graph Data Structures for Bintra.
Models the system and binary diagnostic space as a directed multigraph G = (V, E)
and provides Mermaid diagram rendering and causal path resolution.
"""

from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional, Set
from collections import deque


@dataclass
class EvidenceNode:
    """A diagnostic entity within the Evidence Graph."""
    id: str
    node_type: str
    label: str
    properties: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.node_type,
            "label": self.label,
            "properties": self.properties
        }


@dataclass
class EvidenceEdge:
    """A causal or structural relationship between two diagnostic entities."""
    source: str
    target: str
    relation: str
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "relation": self.relation,
            "metadata": self.metadata
        }


class EvidenceGraph:
    """
    Directed Causality Graph G = (V, E).
    Represents relationships between target executable, sections, imports,
    Ghidra AST functions/blocks, host OS, PnP devices, drivers, and crash telemetry.
    """

    def __init__(self):
        self.nodes: Dict[str, EvidenceNode] = {}
        self.edges: List[EvidenceEdge] = []
        self._adj: Dict[str, List[EvidenceEdge]] = {}
        self._rev_adj: Dict[str, List[EvidenceEdge]] = {}

    def add_node(self, node_id: str, node_type: str, label: str, **properties) -> EvidenceNode:
        """Adds or updates a node in the graph."""
        props = properties.copy()
        if "properties" in props and isinstance(props["properties"], dict):
            inner_props = props.pop("properties")
            props.update(inner_props)
        existing = self.nodes.get(node_id)
        if existing is not None:
            # Merge, never silently drop earlier properties (cycle 4).
            merged = dict(existing.properties)
            merged.update(props)
            props = merged
        node = EvidenceNode(id=node_id, node_type=node_type, label=str(label), properties=props)
        self.nodes[node_id] = node
        if node_id not in self._adj:
            self._adj[node_id] = []
        if node_id not in self._rev_adj:
            self._rev_adj[node_id] = []
        return node

    def add_edge(self, source_id: str, target_id: str, relation: str, **metadata) -> Optional[EvidenceEdge]:
        """Creates a directed causal relationship edge."""
        if source_id not in self.nodes or target_id not in self.nodes:
            return None
        meta = metadata.copy()
        if "metadata" in meta and isinstance(meta["metadata"], dict):
            inner_meta = meta.pop("metadata")
            meta.update(inner_meta)
        edge = EvidenceEdge(source=source_id, target=target_id, relation=relation, metadata=meta)
        self.edges.append(edge)
        self._adj[source_id].append(edge)
        self._rev_adj[target_id].append(edge)
        return edge

    def get_node(self, node_id: str) -> Optional[EvidenceNode]:
        return self.nodes.get(node_id)

    def get_edges_from(self, source_id: str) -> List[EvidenceEdge]:
        return self._adj.get(source_id, [])

    def get_edges_to(self, target_id: str) -> List[EvidenceEdge]:
        return self._rev_adj.get(target_id, [])

    def find_causal_path(self, start_id: str, end_id: str) -> List[str]:
        """Finds the shortest directed path from start_id to end_id via BFS."""
        if start_id not in self.nodes or end_id not in self.nodes:
            return []

        queue = deque([[start_id]])
        visited: Set[str] = {start_id}

        while queue:
            path = queue.popleft()
            curr = path[-1]
            if curr == end_id:
                return path

            for edge in self._adj.get(curr, []):
                nxt = edge.target
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(path + [nxt])

        return []

    def to_dict(self) -> Dict[str, Any]:
        """Serializes the graph into a JSON-serializable dictionary."""
        return {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges]
        }

    def to_mermaid(self) -> str:
        """
        Renders the Evidence Graph as a Mermaid flowchart diagram.
        Applies distinctive shapes and styling for crash nodes, Ghidra functions, and hardware.
        """
        lines = ["flowchart TD"]

        # 1. Define nodes with collision-free sanitized IDs and shapes
        sanitized_map: Dict[str, str] = {}
        used_sids: Set[str] = set()

        def _sanitize(nid: str) -> str:
            if nid in sanitized_map:
                return sanitized_map[nid]
            base = re.sub(r"[^A-Za-z0-9_]", "_", nid) or "node"
            if base[0].isdigit():
                base = "n_" + base
            cand = base
            suffix = 2
            while cand in used_sids:
                cand = f"{base}_{suffix}"
                suffix += 1
            sanitized_map[nid] = cand
            used_sids.add(cand)
            return cand

        for n in self.nodes.values():
            s_id = _sanitize(n.id)
            clean_label = re.sub(r"[\r\n\[\]{}()|<>]", " ", str(n.label)).replace('"', "'")

            if n.node_type == "CRASH_TELEMETRY":
                lines.append(f'    {s_id}{{"CRASH: {clean_label}"}}:::crashClass')
            elif n.node_type == "ACCESS_VIOLATION_ROOT":
                lines.append(f'    {s_id}["ROOT: {clean_label}"]:::rootClass')
            elif n.node_type == "GHIDRA_FUNCTION":
                lines.append(f'    {s_id}(["FUNC: {clean_label}"]):::funcClass')
            elif n.node_type == "PE_SECTION":
                lines.append(f'    {s_id}[["SEC: {clean_label}"]]:::secClass')
            elif n.node_type == "HARDWARE_DEVICE":
                lines.append(f'    {s_id}[/"HW: {clean_label}"/]:::hwClass')
            elif n.node_type == "KERNEL_DRIVER":
                lines.append(f'    {s_id}[/"DRV: {clean_label}"/]:::drvClass')
            else:
                lines.append(f'    {s_id}["{clean_label}"]')

        # 2. Define edges
        for e in self.edges:
            s_src = _sanitize(e.source)
            s_tgt = _sanitize(e.target)
            rel_label = re.sub(r"[\r\n|]", " ", str(e.relation)).replace("_", " ").replace('"', "'")
            lines.append(f'    {s_src} -->|"{rel_label}"| {s_tgt}')

        # 3. Class definitions for styling
        lines.append("")
        lines.append("    classDef crashClass fill:#f87171,stroke:#b91c1c,stroke-width:2px,color:#fff;")
        lines.append("    classDef rootClass fill:#fbbf24,stroke:#d97706,stroke-width:2px,color:#000;")
        lines.append("    classDef funcClass fill:#60a5fa,stroke:#1d4ed8,stroke-width:2px,color:#fff;")
        lines.append("    classDef secClass fill:#a78bfa,stroke:#6d28d9,stroke-width:1px,color:#fff;")
        lines.append("    classDef hwClass fill:#34d399,stroke:#047857,stroke-width:1px,color:#fff;")
        lines.append("    classDef drvClass fill:#38bdf8,stroke:#0284c7,stroke-width:1px,color:#fff;")

        return "\n".join(lines)


def evaluate_data_flow_crash_causality(
    ghidra_data_flow: Dict[str, Any],
    crash_rca: Dict[str, Any],
    provenance: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Rigorously evaluates the epistemic relationship between Ghidra High P-Code
    data flow slice and Crash RCA telemetry.
    Categorizes into 4 epistemic levels:
      1. CAUSALLY_VALIDATED (epistemic_confidence: 0.95):
         Requires cryptographically verified Ghidra provenance, exact crash instruction
         matching a verified sink with exact culprit register flow, and continuous def-use slice.
      2. CAUSAL_HYPOTHESIS (epistemic_confidence: 0.70):
         Requires cryptographically verified Ghidra provenance, with intermediate slice
         operation or adjacent sink matching culprit register.
      3. CORRELATED (epistemic_confidence: 0.50):
         Function context match, or unverified/heuristic Ghidra provenance.
      4. CO_OCCURRENCE (epistemic_confidence: 0.20):
         Background presence without causal topological convergence.
    """
    if not isinstance(ghidra_data_flow, dict):
        ghidra_data_flow = {}
    if not isinstance(crash_rca, dict):
        crash_rca = {}
    def _parse_addr(val: Any) -> Optional[int]:
        if val is None or isinstance(val, bool):
            return None
        if isinstance(val, int):
            return val
        if isinstance(val, str):
            v = val.strip().lower()
            if v.startswith("0x"):
                try:
                    return int(v, 16)
                except ValueError:
                    return None
            try:
                return int(v)
            except ValueError:
                return None
        return None

    def _tok_words(tok: Any) -> Set[str]:
        if tok is None:
            return set()
        if isinstance(tok, dict):
            words: Set[str] = set()
            for k in ("name", "repr", "def_id", "offset"):
                v = tok.get(k)
                if v is not None:
                    words.update(re.findall(r"[A-Za-z0-9_]+", str(v).upper()))
            return words
        return set(re.findall(r"[A-Za-z0-9_]+", str(tok).upper())) if tok else set()

    def _token_contains_register(tok: Any, reg_set: Set[str]) -> bool:
        if not tok or not reg_set:
            return False
        # Exact word token matching to eliminate substring false-positives (e.g. 'AX' in 'TAX')
        return bool(_tok_words(tok) & reg_set)

    def _flatten_tok(tok: Any) -> str:
        if tok is None:
            return ""
        if isinstance(tok, dict):
            return str(tok.get("repr") or tok.get("name") or tok.get("def_id") or "")
        return str(tok)

    # Check cryptographic provenance upfront
    if not provenance and isinstance(ghidra_data_flow, dict):
        provenance = ghidra_data_flow.get("provenance")

    is_crypto_proven = False
    prov_warning = ""
    epistemic_reasons = []
    if provenance and isinstance(provenance, dict):
        prov_status = provenance.get("status") or provenance.get("verification_level")
        if prov_status == "VERIFIED_CRYPTOGRAPHIC_HASH":
            is_crypto_proven = True
        else:
            prov_warning = f"[Unverified Provenance: {prov_status}] Cryptographic SHA-256 match missing or quarantined. "
            epistemic_reasons.append(f"Provenance verification missing or heuristic ({prov_status}); capped at CORRELATED (<=0.50)")
    else:
        prov_warning = "[Unverified Provenance: NOT_PROVIDED] Ghidra export lacks cryptographic hash verification. "
        epistemic_reasons.append("Provenance verification missing or heuristic (NOT_PROVIDED); capped at CORRELATED (<=0.50)")

    # fault_rva=0 is a real RVA; `or` silently substituted the VA.
    _fr = crash_rca.get("fault_rva")
    fault_rva = _parse_addr(_fr if _fr is not None else crash_rca.get("fault_address"))
    fault_va = _parse_addr(crash_rca.get("fault_virtual_address"))
    culprit_reg = str(crash_rca.get("culprit_register") or "").upper().strip()

    _base_reg_families = [
        {"EAX", "RAX", "AX", "AL", "AH"},
        {"EBX", "RBX", "BX", "BL", "BH"},
        {"ECX", "RCX", "CX", "CL", "CH"},
        {"EDX", "RDX", "DX", "DL", "DH"},
        {"ESI", "RSI", "SI", "SIL"},
        {"EDI", "RDI", "DI", "DIL"},
        {"ESP", "RSP", "SP", "SPL"},
        {"EBP", "RBP", "BP", "BPL"},
        {"EIP", "RIP", "IP"},
        {"R8", "R8D", "R8W", "R8B"},
        {"R9", "R9D", "R9W", "R9B"},
        {"R10", "R10D", "R10W", "R10B"},
        {"R11", "R11D", "R11W", "R11B"},
        {"R12", "R12D", "R12W", "R12B"},
        {"R13", "R13D", "R13W", "R13B"},
        {"R14", "R14D", "R14W", "R14B"},
        {"R15", "R15D", "R15W", "R15B"},
    ]
    reg_families = {reg: fam for fam in _base_reg_families for reg in fam}
    target_reg_set = reg_families.get(culprit_reg, {culprit_reg}) if culprit_reg else set()

    sink_addrs = set()
    sink_tokens: Set[str] = set()
    colocated_sink_tokens: Optional[Set[str]] = None
    colocated_sink_addrs: Set[int] = set()
    has_exact_sink = False
    has_colocated_sink_reg = False

    sinks_list = ghidra_data_flow.get("sinks")
    if sinks_list is None:
        sinks_list = ghidra_data_flow.get("sinks_sample") or []

    if not isinstance(sinks_list, list):
        sinks_list = []
    for s in sinks_list:
        if isinstance(s, dict):
            a = _parse_addr(s.get("address"))
            entry_tokens: Set[str] = set()
            for field in ("var", "output"):
                if s.get(field) is not None:
                    ft = _flatten_tok(s[field])
                    if ft:
                        entry_tokens.add(ft)
            for inp in (s.get("inputs", []) if isinstance(s.get("inputs", []), list) else []):
                ft = _flatten_tok(inp)
                if ft:
                    entry_tokens.add(ft)
            sink_tokens.update(entry_tokens)
            if a is not None:
                sink_addrs.add(a)
                addr_matches = (
                    (fault_rva is not None and a == fault_rva)
                    or (fault_va is not None and a == fault_va)
                )
                if addr_matches:
                    has_exact_sink = True
                    colocated_sink_addrs.add(a)
                    if any(_token_contains_register(tok, target_reg_set) for tok in entry_tokens):
                        has_colocated_sink_reg = True
                        if colocated_sink_tokens is None:
                            colocated_sink_tokens = set()
                        colocated_sink_tokens.update(entry_tokens)
        elif isinstance(s, str):
            sink_tokens.add(s)

    slice_op_addrs = set()
    slice_tokens = set(sink_tokens)
    slice_chain_words: Set[str] = set()
    backward_slice = ghidra_data_flow.get("backward_slice") or []
    if not isinstance(backward_slice, list):
        backward_slice = []
    for op in backward_slice:
        if isinstance(op, dict):
            a = _parse_addr(op.get("address"))
            if a is not None:
                slice_op_addrs.add(a)
            for out_k in ("output", "var"):
                if op.get(out_k) is not None:
                    ft = _flatten_tok(op[out_k])
                    if ft:
                        slice_tokens.add(ft)
                        slice_chain_words.update(_tok_words(ft))
            for ot in (op.get("output_tokens", []) if isinstance(op.get("output_tokens", []), list) else []):
                slice_chain_words.update(_tok_words(ot))
            for inp in (op.get("inputs", []) if isinstance(op.get("inputs", []), list) else []):
                ft = _flatten_tok(inp)
                if ft:
                    slice_tokens.add(ft)
                    slice_chain_words.update(_tok_words(ft))
        elif isinstance(op, str):
            slice_tokens.add(op)
            slice_chain_words.update(_tok_words(op))

    sources = ghidra_data_flow.get("sources")
    if sources is None:
        sources = ghidra_data_flow.get("sources_sample") or []
    if not isinstance(sources, list):
        sources = []
    source_words: Set[str] = set()
    for s in sources:
        if isinstance(s, dict):
            a = _parse_addr(s.get("address"))
            if a is not None:
                slice_op_addrs.add(a)
            for v_k in ("var", "output"):
                if s.get(v_k) is not None:
                    v_str = _flatten_tok(s[v_k])
                    if v_str:
                        slice_tokens.add(v_str)
                        source_words.update(_tok_words(v_str))
            for inp in (s.get("inputs", []) if isinstance(s.get("inputs", []), list) else []):
                i_str = _flatten_tok(inp)
                if i_str:
                    slice_tokens.add(i_str)
                    source_words.update(_tok_words(i_str))
        elif isinstance(s, str):
            slice_tokens.add(s)
            source_words.update(_tok_words(s))

    has_slice_op_match = (
        (fault_rva is not None and fault_rva in slice_op_addrs) or
        (fault_va is not None and fault_va in slice_op_addrs)
    )

    all_slice_addrs = sink_addrs | slice_op_addrs
    has_adjacent_address = False
    if not (has_exact_sink or has_slice_op_match):
        for a in all_slice_addrs:
            if (fault_rva is not None and abs(a - fault_rva) <= 64) or (fault_va is not None and abs(a - fault_va) <= 64):
                has_adjacent_address = True
                break

    has_sink_register_match = any(_token_contains_register(tok, target_reg_set) for tok in sink_tokens)
    has_slice_register_match = any(_token_contains_register(tok, target_reg_set) for tok in slice_tokens)

    # Continuous def-use lineage requires either:
    #   (a) a backward_slice actually anchored to the faulting sink (not a separate sink) & sharing tokens with the co-located sink/register, OR
    #   (b) verified sources connecting directly into the co-located sink / culprit register when backward_slice is empty.
    sink_words: Set[str] = set()
    if colocated_sink_tokens:
        for tok in colocated_sink_tokens:
            sink_words.update(_tok_words(tok))
    sliced_from_addr = _parse_addr(ghidra_data_flow.get("sliced_from_address"))
    slice_from_mismatch = (
        sliced_from_addr is not None
        and (fault_rva is None or sliced_from_addr != fault_rva)
        and (fault_va is None or sliced_from_addr != fault_va)
    )
    backward_slice_connects = (
        bool(backward_slice)
        and not slice_from_mismatch
        and (
            bool(slice_chain_words & (sink_words | target_reg_set))
            or bool(slice_op_addrs & colocated_sink_addrs)
        )
    )
    source_connects = bool(sources) and bool(source_words & (sink_words | target_reg_set))
    has_connected_slice = backward_slice_connects or source_connects

    fn_name = str(ghidra_data_flow.get("function") or "").lower()
    _fault_mod = str(crash_rca.get("fault_module") or "").lower()
    fault_fn = str(crash_rca.get("fault_function") or "").lower()
    fn_entry = _parse_addr(ghidra_data_flow.get("entry_point"))
    has_function_match = False
    if fn_entry is not None and (
        (fault_rva is not None and fn_entry <= fault_rva < fn_entry + 0x2000)
        or (fault_va is not None and fn_entry <= fault_va < fn_entry + 0x2000)
    ):
        has_function_match = True
    elif fn_name and fault_fn and fn_name == fault_fn:
        has_function_match = True
    # Module-name substring (fn "a" in "app.exe") is not a function match.

    slice_depth = len(backward_slice)

    # Level 1: Deterministic Causality (Requires cryptographic provenance, SAME-sink addr+reg, and def-use lineage)
    if is_crypto_proven and has_exact_sink and has_colocated_sink_reg and has_connected_slice:
        addr_str = hex(fault_rva) if fault_rva is not None else hex(fault_va)
        return {
            "level": "CAUSALLY_VALIDATED",
            "relation": "EXPLAINS_DATA_PROVENANCE",
            "relation_semantic": "CAUSALLY_VALIDATED_FAULT_PATHWAY",
            "epistemic_confidence": 0.95,
            "weight": 0.95,
            "register_matched": True,
            "epistemic_reasons": ["Exact co-located sink address/culprit register match and def-use lineage with verified cryptographic provenance"],
            "confidence_rationale": (
                f"Deterministic causality: cryptographically verified Ghidra slice sink at {addr_str} directly manipulates "
                f"culprit register {culprit_reg} across {max(1, slice_depth)} def-use operations leading to crash exception."
            ),
        }

    # Level 2: Causal Hypothesis (Verified provenance, nearby/intermediate/disconnected-sink correlation)
    if is_crypto_proven and (
        (has_exact_sink and has_colocated_sink_reg) or
        (has_exact_sink and has_slice_register_match) or
        (has_slice_op_match and has_slice_register_match) or
        (has_adjacent_address and has_sink_register_match)
    ):
        reasons_lvl2 = ["Nearby, intermediate, or isolated-sink instruction/register correlation with verified provenance"]
        if has_exact_sink and has_colocated_sink_reg and not has_connected_slice:
            reasons_lvl2.append("Def-use slice/source lineage to faulting sink is incomplete; capped at CAUSAL_HYPOTHESIS (0.70)")
        return {
            "level": "CAUSAL_HYPOTHESIS",
            "relation": "HYPOTHESIZES_FAULT_INPUT",
            "relation_semantic": "CAUSAL_HYPOTHESIS",
            "epistemic_confidence": 0.70,
            "weight": 0.70,
            "register_matched": bool(has_colocated_sink_reg or has_slice_register_match),
            "epistemic_reasons": reasons_lvl2,
            "confidence_rationale": (
                f"Causal hypothesis: verified data flow slice correlates with culprit register {culprit_reg} "
                f"along execution pathway near faulting address without complete end-to-end proof."
            ),
        }

    # Level 3: Correlated (Contextual function match, or unverified/heuristic Ghidra provenance)
    if has_function_match or has_exact_sink or has_slice_op_match:
        conf = 0.50 if not is_crypto_proven else 0.55
        reasons = list(epistemic_reasons)
        if not reasons:
            reasons.append("Data flow slice resides in function context or overlaps registers/addresses without full deterministic proof")
        return {
            "level": "CORRELATED",
            "relation": "CORRELATES_WITH_FAULT",
            "relation_semantic": "CORRELATED_FUNCTION_CONTEXT",
            "epistemic_confidence": conf,
            "weight": conf,
            "register_matched": bool(has_colocated_sink_reg or has_slice_register_match),
            "epistemic_reasons": reasons,
            "confidence_rationale": (
                f"{prov_warning}Correlated context: data flow slice resides in function context or overlaps registers/addresses, "
                f"but complete def-use causal path to crash sink is not deterministically proven."
            ),
        }

    # Level 4: Co-occurrence
    reasons = list(epistemic_reasons)
    reasons.append("No shared instruction addresses or register operands between slice and crash telemetry")
    return {
        "level": "CO_OCCURRENCE",
        "relation": "CO_OCCURS_IN_INCIDENT",
        "relation_semantic": "CO_OCCURRENCE",
        "epistemic_confidence": 0.20,
        "weight": 0.20,
        "register_matched": bool(has_colocated_sink_reg or has_slice_register_match),
        "epistemic_reasons": reasons,
        "confidence_rationale": (
            f"{prov_warning}Co-occurrence only: Ghidra static slice and crash telemetry were both recorded in incident, "
            f"but do not share instruction addresses or register operands."
        ),
    }
def fuse_static_dynamic_ghidra(
    pe_forensics: Optional[Dict[str, Any]] = None,
    crash_rca: Optional[Dict[str, Any]] = None,
    ghidra_call_graph: Optional[Dict[str, Any]] = None,
    ghidra_data_flow: Optional[Dict[str, Any]] = None,
    binary_inspection: Optional[Dict[str, Any]] = None,
    signature_intel: Optional[Dict[str, Any]] = None,
    deobfuscation: Optional[Dict[str, Any]] = None,
    ghidra_provenance: Optional[Dict[str, Any]] = None,
    sensory_audit: Optional[Dict[str, Any]] = None,
    embedded_ai_scan: Optional[Dict[str, Any]] = None,
    slack_forensics: Optional[Dict[str, Any]] = None,
    *, assess_evidence: bool = False,
) -> Dict[str, Any]:
    """
    Fuses static PE inspection, PE deep forensics (.pdata, RTTI, PDB),
    digital signature trust intelligence, deobfuscation telemetry,
    MiniDump/Crash RCA, and Ghidra Call-Graph / Data-Flow slices into a
    unified EvidenceGraph.

    The three optional trailing inputs (sensory_audit, embedded_ai_scan,
    slack_forensics) extend the graph with Sensory-Cortex perception,
    embedded neural-asset discoveries, and slack-space/overlay findings
    without altering any pre-existing node or edge contract.
    """
    # Non-dict inputs are absent evidence, not crashes (cycle 4).
    pe_forensics = pe_forensics if isinstance(pe_forensics, dict) else None
    crash_rca = crash_rca if isinstance(crash_rca, dict) else None
    ghidra_call_graph = ghidra_call_graph if isinstance(ghidra_call_graph, dict) else None
    ghidra_data_flow = ghidra_data_flow if isinstance(ghidra_data_flow, dict) else None
    binary_inspection = binary_inspection if isinstance(binary_inspection, dict) else None
    signature_intel = signature_intel if isinstance(signature_intel, dict) else None
    deobfuscation = deobfuscation if isinstance(deobfuscation, dict) else None
    ghidra_provenance = ghidra_provenance if isinstance(ghidra_provenance, dict) else None
    sensory_audit = sensory_audit if isinstance(sensory_audit, dict) else None
    embedded_ai_scan = embedded_ai_scan if isinstance(embedded_ai_scan, dict) else None
    slack_forensics = slack_forensics if isinstance(slack_forensics, dict) else None
    graph = EvidenceGraph()
    bin_props: Dict[str, Any] = {}
    bin_label = "target.exe"
    bin_id = "pe:unknown"

    if pe_forensics and pe_forensics.get("status") == "ok":
        def _sub(d, k):
            v = d.get(k) if isinstance(d, dict) else None
            return v if isinstance(v, dict) else {}
        bin_id = f"pe:{str(pe_forensics.get('sha256') or 'unknown')[:12]}"
        bin_label = str(pe_forensics.get("file") or bin_label)
        bin_props.update({
            "pdata_functions": _sub(pe_forensics, "pdata_functions").get("total_runtime_functions", 0),
            "rtti_vftables": _sub(pe_forensics, "msvc_rtti").get("vftables_count", 0),
            "pdb_matched": _sub(_sub(pe_forensics, "pdb_correlation"), "pdb_verification").get("guid_match", False),
        })

    if binary_inspection and isinstance(binary_inspection, dict):
        if bin_id == "pe:unknown":
            sha = str(binary_inspection.get("sha256") or binary_inspection.get("file_hash") or "inspected")
            bin_id = f"pe:{sha[:12]}"
            bin_label = str(binary_inspection.get("file_name") or binary_inspection.get("file_path") or bin_label)
        bin_props["format"] = binary_inspection.get("format")
        ent = (
            binary_inspection.get("overall_entropy")
            or binary_inspection.get("overall_shannon_entropy")
            or binary_inspection.get("shannon_entropy")
            or (binary_inspection.get("embedded_ai_scan") or {}).get("overall_shannon_entropy")
            or (embedded_ai_scan or {}).get("overall_shannon_entropy")
        )
        if ent is None:
            # Size-weighted aggregate; ELF sections use "size", PE uses
            # "raw_size", and zero-size sections carry no weight (cycle 2:
            # equal-weight mean reported 2.604 for a 1.7832-entropy ELF).
            secs = []
            for s in (binary_inspection.get("sections") or []):
                if not isinstance(s, dict) or s.get("shannon_entropy") is None:
                    continue
                size = s.get("raw_size", s.get("size", 0))
                if isinstance(size, (int, float)) and not isinstance(size, bool) and size > 0 and isinstance(s["shannon_entropy"], (int, float)):
                    secs.append((float(s["shannon_entropy"]), int(size)))
            if secs:
                total_raw = sum(size for _, size in secs)
                ent = round(sum(e * size for e, size in secs) / total_raw, 4)
        bin_props["entropy"] = ent

    if bin_id != "pe:unknown":
        # An ELF target is not a PE binary and must not inherit the
        # "target.exe" default label (cycle-2 ground truth).
        fmt = str(bin_props.get("format") or "").upper()
        if fmt == "ELF":
            node_type = "ELF_BINARY"
            if bin_id.startswith("pe:"):
                bin_id = "elf:" + bin_id[3:]
            if bin_label == "target.exe":
                bin_label = "target.elf"
        else:
            node_type = "PE_BINARY"
        graph.add_node(bin_id, node_type, bin_label, properties=bin_props)

    if signature_intel and isinstance(signature_intel, dict):
        trust_stat = signature_intel.get("trust_status", "UNKNOWN")
        sig_id = f"sig:{trust_stat}"
        is_ver = bool(signature_intel.get("is_verified", False))
        graph.add_node(
            sig_id,
            "SIGNATURE_TRUST",
            f"Signature: {trust_stat}",
            properties={
                "evidence_source": "WINDOWS_SIGNATURE_INTELLIGENCE",
                "verification_level": "CRYPTOGRAPHIC_VALIDATION" if is_ver else "CRYPTOGRAPHIC_STRUCTURE_PARSE",
                "signature_present": bool(signature_intel.get("signature_present", False)),
                "is_verified": is_ver,
                "signature_type": signature_intel.get("signature_type", "NONE"),
                "is_whql_certified": bool(signature_intel.get("is_whql_certified", False)),
                "timestamp_status": signature_intel.get("timestamp_status", "UNKNOWN"),
                "expiration_status": signature_intel.get("expiration_status", "UNKNOWN"),
            },
        )
        if bin_id in graph.nodes:
            graph.add_edge(
                bin_id,
                sig_id,
                "HAS_TRUST_POSTURE",
                metadata={
                    "weight": 0.95 if is_ver else 0.80,
                    "evidence_source": "WINDOWS_SIGNATURE_INTELLIGENCE",
                    "verification_level": "CRYPTOGRAPHIC_VALIDATION" if is_ver else "CRYPTOGRAPHIC_STRUCTURE_PARSE",
                    "relation_semantic": "AUTHENTICODE_TRUST_POSTURE",
                    "epistemic_confidence": 0.95 if is_ver else 0.80,
                    "confidence_rationale": "Direct WinVerifyTrust or ASN.1 structural certificate chain validation.",
                },
            )

    if deobfuscation and isinstance(deobfuscation, dict):
        cff = deobfuscation.get("control_flow_flattening")
        cff = cff if isinstance(cff, dict) else {}
        has_cff = bool(cff.get("has_control_flow_flattening", False))
        try:
            op_cnt = int(deobfuscation.get("opaque_predicates_detected", 0) or 0)
        except (TypeError, ValueError):
            op_cnt = 0
        if has_cff or op_cnt > 0:
            obf_id = "obf:signals"
            graph.add_node(
                obf_id,
                "OBFUSCATION_SIGNAL",
                f"Obfuscation (CFF={has_cff}, OpaquePreds={op_cnt})",
                properties={
                    "evidence_source": "CONTINUOUS_DEOBFUSCATOR",
                    "verification_level": "HEURISTIC_DISASSEMBLY_PATTERN",
                    "has_control_flow_flattening": has_cff,
                    "opaque_predicates_detected": op_cnt,
                    "dead_instruction_bytes": deobfuscation.get("dead_instruction_bytes", 0),
                },
            )
            if bin_id in graph.nodes:
                graph.add_edge(
                    bin_id,
                    obf_id,
                    "EXHIBITS_OBFUSCATION",
                    metadata={
                        "weight": 0.85,
                        "evidence_source": "CONTINUOUS_DEOBFUSCATOR",
                        "verification_level": "HEURISTIC_DISASSEMBLY_PATTERN",
                        "relation_semantic": "DETECTED_ANTI_ANALYSIS_STRUCTURES",
                        "epistemic_confidence": 0.85,
                        "confidence_rationale": "Algebraic invariant elimination and control-flow flattening dispatcher detection.",
                    },
                )

    if crash_rca and isinstance(crash_rca, dict) and crash_rca.get("status") != "error":
        exc_code = crash_rca.get("exception_code", "UNKNOWN_EXCEPTION")
        crash_id = f"crash:{exc_code}"
        graph.add_node(
            crash_id,
            "CRASH_EVENT",
            f"{exc_code} ({crash_rca.get('root_cause_classification', 'UNKNOWN')})",
            properties={
                "evidence_source": "CRASH_ROOT_CAUSE_ANALYZER",
                "verification_level": "OBSERVED_CRASH_TELEMETRY",
                "culprit_register": crash_rca.get("culprit_register"),
                "fault_address": (
                    crash_rca.get("fault_address")
                    or crash_rca.get("target_address")
                    or crash_rca.get("fault_virtual_address")
                ),
                "fault_module": crash_rca.get("fault_module"),
                "fault_rva": crash_rca.get("fault_rva"),
                "fault_virtual_address": crash_rca.get("fault_virtual_address"),
                "confidence": crash_rca.get("confidence"),
            },
        )
        if bin_id in graph.nodes:
            graph.add_edge(
                bin_id,
                crash_id,
                "EXHIBITED_FAULT",
                metadata={
                    "weight": 0.95,
                    "evidence_source": "CRASH_ROOT_CAUSE_ANALYZER",
                    "verification_level": "OBSERVED_CRASH_TELEMETRY",
                    "relation_semantic": "MINIDUMP_EXCEPTION_FAULT",
                    "epistemic_confidence": 0.95,
                    "confidence_rationale": "Hardware exception record and process memory layout at crash instant.",
                },
            )

    def _resolve_ghidra_posture(kind_label: str, base_conf: float, base_vlevel: str, base_rat: str):
        if not (ghidra_provenance and isinstance(ghidra_provenance, dict)):
            return 0.50, "PROVENANCE_NOT_PROVIDED", f"{kind_label} provenance metadata was not provided."
        p_status = ghidra_provenance.get("status")
        if p_status == "VERIFIED_CRYPTOGRAPHIC_HASH":
            return 0.95, "CRYPTOGRAPHIC_PROVENANCE_VERIFIED", f"Cryptographically verified SHA-256 {kind_label} against target binary."
        if p_status == "HEURISTIC_NAME_MATCH":
            return 0.60, "HEURISTIC_FILENAME_MATCH", f"{kind_label} loaded under unverified filename heuristic; cryptographic hash missing."
        return 0.40, "UNVERIFIED_PROVENANCE_QUARANTINED", f"{kind_label} lacks verified cryptographic provenance ({p_status})."

    if ghidra_call_graph and ghidra_call_graph.get("status") == "ok":
        cg_id = "ghidra:call_graph"
        cg_confidence, cg_vlevel, cg_rationale = _resolve_ghidra_posture(
            "call graph",
            0.90,
            "STATIC_TOPOLOGY_EXTRACTION",
            "High P-Code call graph and sensitive Win32 API reachability paths.",
        )

        graph.add_node(
            cg_id,
            "GHIDRA_CALL_GRAPH",
            f"CallGraph ({ghidra_call_graph.get('functions_indexed', 0)} funcs)",
            properties={
                "evidence_source": "GHIDRA_STATIC_ANALYZER",
                "verification_level": cg_vlevel,
                "call_edges": ghidra_call_graph.get("call_edges_count", 0),
                "indirect_calls": ghidra_call_graph.get("indirect_calls_count", 0),
                "sensitive_apis": ghidra_call_graph.get("sensitive_api_reachability_count",
                    len(ghidra_call_graph["sensitive_api_reachability"]) if isinstance(ghidra_call_graph.get("sensitive_api_reachability"), list) else 0),
                "provenance_status": ghidra_provenance.get("status") if ghidra_provenance else "NOT_PROVIDED",
            },
        )
        if bin_id in graph.nodes:
            graph.add_edge(
                bin_id,
                cg_id,
                "DECOMPILED_TOPOLOGY",
                metadata={
                    "weight": cg_confidence,
                    "evidence_source": "GHIDRA_STATIC_ANALYZER",
                    "verification_level": cg_vlevel,
                    "relation_semantic": "DISASSEMBLED_CALL_TOPOLOGY",
                    "epistemic_confidence": cg_confidence,
                    "confidence_rationale": cg_rationale,
                },
            )

    if ghidra_data_flow and ghidra_data_flow.get("status") == "ok":
        fn_name = ghidra_data_flow.get("function", "unknown")
        df_id = f"ghidra:slice:{fn_name}"
        df_confidence, df_vlevel, df_rationale = _resolve_ghidra_posture(
            "data flow slice",
            0.90,
            "STATIC_SSA_SLICE",
            "High P-Code SSA def-use intra-procedural slice.",
        )

        graph.add_node(
            df_id,
            "DATA_FLOW_SLICE",
            f"DataFlow Slice: {fn_name}",
            properties={
                "evidence_source": "GHIDRA_STATIC_ANALYZER",
                "verification_level": df_vlevel,
                "sources_count": ghidra_data_flow.get("sources_count", 0),
                "sinks_count": ghidra_data_flow.get("sinks_count", 0),
                "slice_depth": len(ghidra_data_flow["backward_slice"]) if isinstance(ghidra_data_flow.get("backward_slice"), list) else 0,
                "provenance_status": ghidra_provenance.get("status") if ghidra_provenance else "NOT_PROVIDED",
            },
        )
        if "ghidra:call_graph" in graph.nodes:
            graph.add_edge(
                "ghidra:call_graph",
                df_id,
                "CONTAINS_SLICE",
                metadata={
                    "weight": df_confidence,
                    "evidence_source": "GHIDRA_STATIC_ANALYZER",
                    "verification_level": df_vlevel,
                    "relation_semantic": "INTRA_PROCEDURAL_DATA_FLOW",
                    "epistemic_confidence": df_confidence,
                    "confidence_rationale": df_rationale,
                },
            )
        if crash_rca and isinstance(crash_rca, dict) and crash_rca.get("status") != "error":
            exc_code = crash_rca.get("exception_code", "UNKNOWN_EXCEPTION")
            causality = evaluate_data_flow_crash_causality(ghidra_data_flow, crash_rca, provenance=ghidra_provenance)
            graph.add_edge(
                df_id,
                f"crash:{exc_code}",
                causality["relation"],
                metadata={
                    "weight": causality["weight"],
                    "evidence_source": "EVIDENCE_FUSION_ENGINE",
                    "verification_level": causality["level"],
                    "relation_semantic": causality["relation_semantic"],
                    "epistemic_confidence": causality["epistemic_confidence"],
                    "epistemic_reasons": causality.get("epistemic_reasons", []),
                    "confidence_rationale": causality["confidence_rationale"],
                },
            )

    # Sensory Cortex perception channel (10 metaphorical senses)
    if sensory_audit and isinstance(sensory_audit, dict) and sensory_audit.get("senses"):
        cortex_id = "sensory:cortex"
        graph.add_node(
            cortex_id,
            "SENSORY_PERCEPTION",
            f"Sensory Cortex ({sensory_audit.get('active_senses_count', 0)}/10 senses)",
            properties={
                "evidence_source": "CONTINUOUS_SENSORY_CORTEX",
                "verification_level": "HEURISTIC_PERCEPTION_MODEL",
                "active_senses_count": sensory_audit.get("active_senses_count", 0),
                "score_semantics": "Static capability indicator, not measured accuracy",
                "overall_sensory_efficiency": sensory_audit.get("overall_sensory_efficiency"),
            },
        )
        if bin_id in graph.nodes:
            graph.add_edge(
                bin_id,
                cortex_id,
                "IS_PERCEIVED_BY",
                metadata={
                    "weight": 0.70,
                    "evidence_source": "CONTINUOUS_SENSORY_CORTEX",
                    "verification_level": "HEURISTIC_PERCEPTION_MODEL",
                    "relation_semantic": "HOLISTIC_SENSE_PERCEPTION_PROFILE",
                    "epistemic_confidence": 0.70,
                    "confidence_rationale": "Ten-channel behavioral perception model; efficiency scores are capability-presence indicators, not measured accuracy.",
                },
            )

    # Embedded neural inference assets (hybrid native-neural binaries)
    if embedded_ai_scan and isinstance(embedded_ai_scan, dict):
        ai_findings = embedded_ai_scan.get("findings", [])
        if isinstance(ai_findings, list):
            for ai_idx, finding in enumerate(ai_findings):
                if not isinstance(finding, dict):
                    continue
                kind = finding.get("kind") or finding.get("type") or "ASSET"
                ai_id = f"ai:{ai_idx}:{kind}"
                graph.add_node(
                    ai_id,
                    "EMBEDDED_AI_ASSET",
                    str(finding.get("description") or finding.get("framework") or kind),
                    properties={
                        "evidence_source": "HYBRID_BINARY_DISSECTOR",
                        "verification_level": "STATIC_BYTE_SIGNATURE_MATCH",
                        "kind": kind,
                        "file_offset": finding.get("offset", finding.get("file_offset")),
                        "size_bytes": finding.get("size", finding.get("size_bytes")),
                        "shannon_entropy": finding.get("entropy", finding.get("shannon_entropy")),
                    },
                )
                if bin_id in graph.nodes:
                    graph.add_edge(
                        bin_id,
                        ai_id,
                        "EMBEDS_NEURAL_ASSET",
                        metadata={
                            "weight": 0.85,
                            "evidence_source": "HYBRID_BINARY_DISSECTOR",
                            "verification_level": "STATIC_BYTE_SIGNATURE_MATCH",
                            "relation_semantic": "EMBEDDED_INFERENCE_LOGIC_DISCOVERED",
                            "epistemic_confidence": 0.85,
                            "confidence_rationale": "Deterministic byte-signature and container-structure match inside the PE image.",
                        },
                    )

    # Slack space / overlay forensics
    if slack_forensics and isinstance(slack_forensics, dict) and slack_forensics.get("has_trailing_slack"):
        slack_id = "slack:trailing"
        graph.add_node(
            slack_id,
            "SLACK_SPACE",
            f"Slack ({slack_forensics.get('slack_bytes_count', 0)} bytes)",
            properties={
                "evidence_source": "BINARY_SLACK_INSPECTOR",
                "verification_level": "STRUCTURAL_SECTION_GEOMETRY",
                "slack_type": slack_forensics.get("slack_type", "UNMAPPED_SLACK"),
                "slack_bytes_count": slack_forensics.get("slack_bytes_count", 0),
            },
        )
        if bin_id in graph.nodes:
            graph.add_edge(
                bin_id,
                slack_id,
                "HAS_SLACK_SPACE",
                metadata={
                    "weight": 0.80,
                    "evidence_source": "BINARY_SLACK_INSPECTOR",
                    "verification_level": "STRUCTURAL_SECTION_GEOMETRY",
                    "relation_semantic": "TRAILING_UNMAPPED_BYTES",
                    "epistemic_confidence": 0.80,
                    "confidence_rationale": "Section table raw extents compared against physical file size.",
                },
            )

    fused = graph.to_dict()
    result = {
        "status": "ok" if fused["total_nodes"] else "no_evidence",
        "fused_graph": fused,
        "epistemic_classification": "MULTI_SIGNAL_EVIDENCE_FUSION",
    }
    if assess_evidence:
        from .assessment import fusion_assessment
        result["assessment"] = fusion_assessment(
            pe_forensics, binary_inspection, signature_intel, crash_rca, ghidra_provenance)
    return result
