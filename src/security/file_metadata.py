"""Read-only file primitives for callers that have already authorized the target."""
import os
from datetime import datetime, timezone
from typing import Any


def file_error(exc: OSError) -> dict[str, Any]:
    code = getattr(exc, "winerror", None)
    category = {2: "not_found", 3: "not_found", 5: "access_denied",
                32: "sharing_violation", 33: "lock_violation"}.get(code)
    if not category:
        if isinstance(exc, FileNotFoundError):
            category = "not_found"
        elif isinstance(exc, PermissionError):
            category = "access_denied"
    return {"winerror": code, "error_category": category or "io_error"}


def file_metadata(info: os.stat_result) -> dict[str, Any]:
    # On Unix ctime records metadata changes, not creation.
    birth = getattr(info, "st_birthtime", info.st_ctime if os.name == "nt" else None)
    return {
        "file_size": info.st_size,
        "modified_utc": datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat(),
        "created_utc": datetime.fromtimestamp(birth, timezone.utc).isoformat() if birth is not None else None,
    }
