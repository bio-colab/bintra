"""Model-facing internal language (Elias order 2026-12-22).

BINTRA's internal language is for models, not humans: one canonical
numeric-coded envelope for every tool result. Status vocabulary of
20+ human strings collapses to integer codes; prose fields
(description/note/message/epistemic labels) are dropped because a
model needs evidence values, not narration; nulls and empties are
removed; floats are rounded to 4dp. Human rendering stays at the
CLI edge only. Lossless for evidence: every non-prose value survives.
"""
STATUS_CODES = {
    "ok": 0, "success": 0, "matched": 0, "validated": 0,
    "partial": 1, "partial_success": 1, "partial_aborted": 1,
    "not_applicable": 2, "unsupported": 3, "skipped": 4,
    "not_found": 5, "unavailable": 6, "access_denied": 7,
    "error": 8, "invalid": 9, "anomaly": 10, "drifted": 11,
    "tampered": 12, "simulated": 13, "queued": 14, "stopped": 15,
}
PROSE_KEYS = frozenset({
    "description", "note", "message", "epistemic_classification",
    "audit_method", "limits", "confidence_basis", "score_semantics",
    "handle_count_meaning", "loader_mode",
})

def encode(value):
    """Any tool result -> canonical model IR."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in PROSE_KEYS or item is None or item == [] or item == {}:
                continue
            if key == "status" and isinstance(item, str):
                out["s"] = STATUS_CODES.get(item, 99)
                if out["s"] == 99:
                    out["s_raw"] = item
                continue
            out[key] = encode(item)
        return out
    if isinstance(value, (list, tuple)):
        return [encode(item) for item in value]
    if isinstance(value, float):
        return round(value, 4)
    return value

def envelope(result):
    return {"v": 1, "d": encode(result)}
