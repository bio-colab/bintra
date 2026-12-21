"""Local differential benchmark for opt-in evidence assessment. No collection."""
from itertools import product
import json
from pathlib import Path
from statistics import median
import sys
from timeit import repeat

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from windows_intelligence.evidence_engine.graph_model import fuse_static_dynamic_ghidra as fuse


def validate():
    inputs = dict(pe_forensics={"status": "ok", "sha256": "b"*64},
                  binary_inspection={"sha256": "b"*64, "format": "PE"},
                  signature_intel={"status": "ok"},
                  crash_rca={"status": "success", "exception_code": "X"})
    plain = fuse(**inputs)
    assert "windows_intelligence.evidence_engine.assessment" not in sys.modules
    enabled = fuse(**inputs, assess_evidence=True)
    extra = enabled.pop("assessment")
    assert plain == enabled
    assert not extra["claims"]["target_digest"]["independent_corroboration"]
    from windows_intelligence.evidence_engine.assessment import Observation, assess

    count = 0
    for combo in product(range(4), repeat=7):
        rows = [Observation(f"tool{k}", f"root{k//3}" if v else None, v or None, v != 3)
                for k, v in enumerate(combo)]
        result = assess(rows)
        assert result == assess(list(reversed(rows)) + rows)
        conflict = len(set(combo) - {0}) > 1
        assert (result["basis"] == "conflicting_observations") == conflict
        origins = {k//3 for k,v in enumerate(combo) if v in (1,2)}
        assert result["independent_corroboration"] == (not conflict and len(origins) >= 2)
        count += 1

    def micros(fn):
        return round(median(repeat(fn, number=1500, repeat=11))*1e6/1500, 3)

    return {"cases": count, "identical_base": True,
            "default_us": micros(lambda: fuse(**inputs)),
            "assessed_us": micros(lambda: fuse(**inputs, assess_evidence=True)),
            "extra_payload_bytes": len(json.dumps(extra, separators=(",", ":")).encode())}


if __name__ == "__main__":
    print(json.dumps(validate()))
