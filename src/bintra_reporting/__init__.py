"""Shared interpretation of public result fields. Never inspect message text."""
from typing import Any


def failure_kind(result: Any):
    """Only interpret the outer result. Nested statuses belong to their producer."""
    if not isinstance(result, dict):
        return None
    if result.get("schema_version") == "1.0" and "execution" in result:
        return result["execution"] if result["execution"] in ("failed", "denied") else None
    status = str(result.get("status", "")).lower()
    if status == "access_denied" or result.get("decision") == "DENY":
        return "denied"
    if (status in ("error", "failed", "timeout", "nonzero_exit", "output_limit_exceeded")
            or result.get("format") == "FILE_NOT_FOUND" or result.get("is_error") is True):
        return "failed"
    return None


def signals_failure(result: Any) -> bool:
    return failure_kind(result) is not None
