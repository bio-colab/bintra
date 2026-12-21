"""Optional assessment of existing observations. No collectors, I/O or global scores."""
from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Observation:
    source: str
    origin: str | None
    value: object
    complete: bool = True


def assess(observations, *, direct=False):
    """Assess ONE claim in ONE scope. Origins are upstream acquisition families.

    Only adapters may assert origin independence. Unknown origins never confirm.
    Do not return raw values (hashes, host IDs or other private data).
    """
    lineage = {}
    origins = set()
    values = set()
    for item in observations:
        if item.value is None:
            continue
        # Distinguish boolean from numeric values, including zero.
        value = (type(item.value), item.value)
        values.add(value)
        lineage.setdefault(item.source, set()).add(item.origin or "unknown")
        if item.complete and item.origin:
            origins.add(item.origin)
    conflict = len(values) > 1
    if conflict:
        grade, reason = 6, "conflicting_observations"
    elif not origins:
        grade, reason = 6, "insufficient_evidence"
    elif len(origins) > 1:
        grade, reason = 1, "independent_agreement"
    elif direct:
        grade, reason = 2, "single_origin_observation"
    else:
        grade, reason = 3, "single_origin_inference"
    return {"information_credibility": grade, "basis": reason,
            "independent_corroboration": grade == 1, "complete_origins": len(origins),
            "lineage": {key: sorted(lineage[key]) for key in sorted(lineage)}}


def _report(claims, gaps, alternatives=(), ratings=None):
    # Only trusted in-process policy may supply a scoped, documented rating.
    # Never derive it from event counts, tool success or the assessed payload.
    sources = sorted({name for claim in claims.values() for name in claim["lineage"]})
    grades = {}
    for source in sources:
        rating = (ratings or {}).get(source)
        if rating is None:
            grades[source] = {"grade": "F", "basis": "no_track_record"}
        else:
            grade, basis = rating
            if grade not in tuple("ABCDEF") or not isinstance(basis, str) or not basis.strip():
                raise ValueError("Invalid source rating")
            grades[source] = {"grade": grade, "basis": basis}
    return {"version": 1, "source_reliability": grades, "claims": claims,
            "gaps": sorted(set(gaps)), "alternatives": list(alternatives)}


def _digest(obj):
    value = obj.get("sha256") or obj.get("file_hash")
    if isinstance(value, str) and re.fullmatch("[0-9a-fA-F]{64}", value):
        return value.lower()
    return None


def fusion_assessment(pe=None, inspection=None, signature=None, crash=None, provenance=None, *, ratings=None):
    """Check target identity only. A dump is not a second measurement of a file hash."""
    claims, gaps, alternatives = {}, [], []
    observations = []
    for name, data in (("pe", pe), ("inspection", inspection), ("signature", signature)):
        if data is None:
            continue
        if not isinstance(data, dict) or data.get("status") in ("error", "failed", "not_applicable"):
            gaps.append(name + "_unavailable")
            continue
        digest = _digest(data)
        if digest:
            complete = data.get("status") in ("ok", "success", None)
            if not complete:
                gaps.append(name + "_incomplete")
            observations.append(Observation(name, "target_file", digest, complete))
        elif name != "signature":
            gaps.append(name + "_digest_missing")
    if crash is not None and crash.get("status") != "success":
        gaps.append("crash_unverified")
    prov = provenance or {}
    state = prov.get("status", "NOT_PROVIDED")
    if state != "NOT_PROVIDED":
        target_known = any(x.complete for x in observations)
        if not target_known:
            gaps.append("no_target_digest")
        verified = state == "VERIFIED_CRYPTOGRAPHIC_HASH" and prov.get("verified") is True
        if verified:
            digest = _digest({"sha256": prov.get("matched_sha256")})
            observations.append(Observation("ghidra", "target_file", digest, target_known))
            if not digest:
                gaps.append("export_digest_missing")
            if not prov.get("independent_integrity_verified"):
                gaps.append("export_integrity_unverified")
        else:
            gaps.append("export_target_unverified")
            if state == "HEURISTIC_NAME_MATCH":
                alternatives.append("same_name_different_file")
            if str(state).startswith("PROVENANCE_"):
                gaps.append("export_quarantined")
    claims["target_digest"] = assess(observations, direct=True)
    if claims["target_digest"]["basis"] == "conflicting_observations":
        gaps.append("target_identity_unresolved")
        alternatives.extend(("different_artifact", "artifact_changed"))
    elif not observations:
        gaps.append("no_target_digest")
    return _report(claims, gaps, alternatives, ratings)


def hardware_assessment(report, *, ratings=None):
    """Use aggregate fields only. Never request a timeline, a device scan or extra logs."""
    claims, gaps, alternatives = {}, [], []
    history = report.get("history", {})
    sources = history.get("sources", {})
    for name, data in sources.items():
        if data.get("status") != "success" or data.get("truncated"):
            gaps.append(name + "_incomplete")
    if "total_pnp_devices_enumerated" in report:
        count = report["total_pnp_devices_enumerated"]
        claims["pnp_node_count"] = assess([Observation("pnp", "setupapi", count, bool(count))], direct=True)
    for section, key, field in (("usb", "usb_parent_groups", "parent_groups"),
                                ("registry", "usbstor_instances", "instances"),
                                ("wifi", "connected_network_names", "connected_names")):
        data = sources.get(section)
        if data is None:
            continue
        value = data.get(field)
        if field == "parent_groups" and value is not None:
            value = len(value)
        complete = data.get("status") == "success" and not data.get("truncated")
        claims[key] = assess([Observation(section, section, value, complete)], direct=True)
    if "usb" in sources or "registry" in sources:
        gaps.append("physical_usb_count_unknown")
        alternatives.extend(("multiple_ids_per_device", "device_reenumeration"))
    if any(f.get("kind") == "probable_unexpected_shutdown" and f.get("source") == "power"
           for f in history.get("findings", [])):
        # Both records describe a single Windows logging context. Never
        # multiply confidence by the number of pairs or related event IDs.
        power = sources.get("power", {})
        complete = power.get("status") == "success" and not power.get("truncated")
        claims["unexpected_shutdown"] = assess([Observation("power", "system_log", True, complete)])
        gaps.append("shutdown_cause_unknown")
    for name in ("battery", "storage_devices"):
        data = report.get(name)
        if data is not None:
            complete = data.get("status") == "success"
            if not complete:
                gaps.append(name + "_incomplete")
            if name == "battery":
                cells = data.get("batteries", [])
                valid = bool(cells) and all(c.get("health_pct") is not None for c in cells)
                claims["battery_capacity_ratio"] = assess([
                    Observation("powercfg", "firmware", True if valid else None, complete)])
            else:
                count = data.get("summary", {}).get("total_physical_drives")
                claims["physical_disk_count"] = assess([
                    Observation("storage", "ioctl", count, complete and bool(count))], direct=True)
    return _report(claims, gaps, alternatives, ratings)
