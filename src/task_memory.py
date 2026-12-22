# -*- coding: utf-8 -*-
"""Task-context memory: per-target evidence cache, read-only toward targets.

Keyed by target SHA256. Stores confirmed findings, declared hypotheses and
open questions with source and timestamp. Invalidated when the target hash
changes (a different hash is a different record by construction).
Writes only inside the BINTRA workspace.
"""
from __future__ import annotations

import hashlib
import json
import os
import time

SCHEMA = 1
MAX_ENTRIES = 200


def _root(workspace: str | None = None) -> str:
    if workspace:
        return os.path.join(workspace, "task-memory")
    from security.config import default_workspace_dir
    return os.path.join(default_workspace_dir(), "task-memory")


def target_key(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _record_path(key: str, workspace: str | None = None) -> str:
    return os.path.join(_root(workspace), key + ".json")


def load(key: str, workspace: str | None = None) -> dict:
    path = _record_path(key, workspace)
    if not os.path.isfile(path):
        return {"schema": SCHEMA, "key": key, "entries": []}
    with open(path, encoding="utf-8") as fh:
        rec = json.load(fh)
    if rec.get("schema") != SCHEMA or rec.get("key") != key:
        return {"schema": SCHEMA, "key": key, "entries": [], "invalidated": True}
    return rec


def record(key: str, kind: str, text: str, source: str,
           workspace: str | None = None) -> dict:
    """kind: finding | hypothesis | question. Returns the stored entry."""
    if kind not in ("finding", "hypothesis", "question"):
        raise ValueError(f"unknown kind {kind!r}")
    rec = load(key, workspace)
    entry = {"kind": kind, "text": text, "source": source,
             "ts": int(time.time())}
    # Deduplicate identical kind+text, refresh timestamp instead.
    rec["entries"] = [e for e in rec["entries"]
                      if not (e["kind"] == kind and e["text"] == text)]
    rec["entries"].append(entry)
    rec["entries"] = rec["entries"][-MAX_ENTRIES:]
    root = _root(workspace)
    os.makedirs(root, exist_ok=True)
    tmp = _record_path(key, workspace) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(rec, fh, ensure_ascii=False)
    os.replace(tmp, _record_path(key, workspace))
    return entry


def recall(key: str, workspace: str | None = None) -> dict:
    """Compact model-facing summary: findings, hypotheses, open questions."""
    rec = load(key, workspace)
    out = {"key": key[:16], "findings": [], "hypotheses": [], "questions": []}
    bucket = {"finding": "findings", "hypothesis": "hypotheses",
              "question": "questions"}
    for e in rec["entries"]:
        out[bucket[e["kind"]]].append(e["text"])
    out["entries"] = len(rec["entries"])
    return out
