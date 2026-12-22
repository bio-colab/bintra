"""Opt-in compact MCP representation, version 1.

Encode status only when the short keys are unused. Omit empty dictionary
fields and descriptive strings, retaining quantitative evidence, limits,
provenance and failure diagnostics. This view is intentionally lossy.
"""
STATUS_CODES = {
    "ok": 0, "success": 0, "matched": 0, "validated": 0,
    "partial": 1, "partial_success": 1, "partial_aborted": 1,
    "not_applicable": 2, "unsupported": 3, "skipped": 4,
    "not_found": 5, "unavailable": 6, "access_denied": 7,
    "error": 8, "invalid": 9, "anomaly": 10, "drifted": 11,
    "tampered": 12, "simulated": 13, "queued": 14, "stopped": 15,
}
PROSE_KEYS = frozenset({"description", "note", "message"})


def encode(value):
    """Any tool result -> canonical model IR."""
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in PROSE_KEYS and isinstance(item, str) and "status" not in value and "error" not in value:
                continue
            if item is None or item == [] or item == {}:
                continue
            if key == "status" and isinstance(item, str) and "s" not in value and "s_raw" not in value:
                out["s"] = STATUS_CODES.get(item, 99)
                if out["s"] == 99:
                    out["s_raw"] = item
                continue
            out[key] = encode(item)
        return out
    if isinstance(value, (list, tuple)):
        return [encode(item) for item in value]
    return value

def envelope(result):
    return {"v": 1, "d": encode(result)}
