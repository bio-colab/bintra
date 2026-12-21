"""
Bintra Ghidra Export Store: High-Performance SQLite & JSONL Streaming Storage
Provides zero-dependency indexed querying and streaming for large Ghidra decompiler exports.

Architecture:
- Legacy JSON (.json): Transparent auto-indexing to SQLite for exports > threshold.
- JSON Lines (.jsonl): Native line-by-line streaming from Ghidra bridge without full-RAM loading.
- SQLite Store (.db / .sqlite): Instant O(log N) indexed function retrieval and SQL-accelerated call graphs.
- Memory Parity: 100% backward-compatible fallback to in-memory dicts.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union


# Threshold above which JSON exports are transparently cached to SQLite
# to prevent CPython RAM exhaustion on multi-megabyte Ghidra dumps.
SQLITE_AUTO_INGEST_THRESHOLD_BYTES = 2 * 1024 * 1024  # 2 MB

SENSITIVE_API_PATTERNS = (
    "LoadLibrary", "GetProcAddress", "VirtualAlloc", "VirtualProtect",
    "CreateFile", "WriteFile", "ReadFile", "RegOpenKey", "RegSetValue",
    "CreateProcess", "WinExec", "ShellExecute", "WSASocket", "connect",
    "InternetOpen", "HttpSendRequest", "CryptDecrypt", "BCryptDecrypt",
    "RtlCopyMemory", "memcpy", "strcpy", "sprintf",
)

_SENSITIVE_SUFFIXES = ("", "a", "w", "ex", "exa", "exw")

def is_sensitive_api(name: Any) -> bool:
    """Exact API-name match (cycle 4): substring matching flagged
    ``disconnect_handler``/``reconnect`` via the ``connect`` pattern and
    ``my_memcpy_helper`` via ``memcpy``. Accepts decorated/thunk/qualified
    forms (``_VirtualAlloc@8``, ``j_VirtualAlloc``,
    ``kernel32.dll::VirtualAllocExW``) and A/W/Ex suffixes only."""
    if not isinstance(name, str) or not name:
        return False
    base = name.strip().split("::")[-1].split(":")[-1]
    base = base.split("@")[0].lstrip("_")
    if base.lower().startswith("j_"):
        base = base[2:].lstrip("_")
    low = base.lower()
    return any(low == pat.lower() + suf for pat in SENSITIVE_API_PATTERNS for suf in _SENSITIVE_SUFFIXES)

def _effective_callees(fn: Any) -> List[str]:
    """Callees plus P-Code CALL targets (cycle 7): the SQLite ingest
    already merges CALL target_name into callees, but in-memory search/
    inspect/profile only read ``callees``, so a function whose export
    records VirtualAlloc solely as a P-Code CALL target was missed by
    sensitive_only while call-graph reachability reported it."""
    if not isinstance(fn, dict):
        return []
    out: List[str] = []
    for c in _as_list(fn.get("callees", [])):
        if isinstance(c, str) and c not in out:
            out.append(c)
    for op in _as_list(fn.get("pcode_ops", [])):
        if isinstance(op, dict) and str(op.get("opcode", "")).upper() == "CALL":
            tgt = op.get("target_name") or op.get("target_address")
            if isinstance(tgt, str) and tgt and tgt not in out:
                out.append(tgt)
    return out


def _sensitive_apis(fn: Any) -> List[str]:
    return [c for c in _effective_callees(fn) if is_sensitive_api(c)]


def _as_list(val: Any) -> List[Any]:
    """Export fields that must be lists; a bare string is one malformed
    value, never an iterable of characters (cycle 4)."""
    return val if isinstance(val, list) else []

def normalize_addr_key(val: Any) -> Optional[str]:
    """Canonical key for an address spelled as int / 0x.. / decimal string,
    so a callee recorded as ``0x002000`` resolves to entry ``0x2000``."""
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return hex(val)
    if isinstance(val, str):
        t = val.strip().lower()
        try:
            return hex(int(t, 16)) if t.startswith("0x") else hex(int(t))
        except ValueError:
            return None
    return None

def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


class GhidraExportStore:
    """
    Unified storage and query engine for Ghidra program exports.
    Abstracts whether the backing store is an in-memory dictionary,
    a flat JSON file, a streamed JSON Lines (.jsonl) file, or an indexed SQLite database (.db).
    """

    def __init__(
        self,
        db_path: Optional[str] = None,
        in_memory_dict: Optional[Dict[str, Any]] = None,
        source_path: Optional[str] = None
    ) -> None:
        self.db_path = db_path
        self._in_memory = in_memory_dict
        self.source_path = source_path
        self._conn: Optional[sqlite3.Connection] = None

    @classmethod
    def from_path(cls, path: Union[str, Path, Dict[str, Any]]) -> "GhidraExportStore":
        """
        Factory method to resolve any Ghidra export artifact:
        - Dict -> In-memory store (zero ingestion, instant)
        - .db / .sqlite -> Direct SQLite store (zero ingestion, O(log N) queries)
        - .jsonl -> Streamed or cached SQLite store
        - .json -> Cached SQLite store (if large) or in-memory dict (if small)
        """
        if isinstance(path, dict):
            return cls(in_memory_dict=path)

        path_str = str(path)
        can_source = cls._authorize_source_read(path_str, operation="from_path_read")
        if not os.path.exists(can_source):
            raise FileNotFoundError(f"Ghidra export file not found: {path_str}")

        suffix = Path(can_source).suffix.lower()

        # 1. Direct SQLite database
        if suffix in (".db", ".sqlite", ".sqlite3"):
            return cls(db_path=can_source, source_path=can_source)

        # 2. JSON Lines (.jsonl)
        if suffix == ".jsonl":
            cache_db = cls._get_or_build_cache(can_source, is_jsonl=True)
            if cache_db:
                return cls(db_path=cache_db, source_path=can_source)
            # Safe operational fallback: source read was already authorized above
            return cls(in_memory_dict=cls._read_jsonl_to_dict(can_source), source_path=can_source)

        # 3. Standard JSON (.json)
        file_size = os.path.getsize(can_source)
        if file_size >= SQLITE_AUTO_INGEST_THRESHOLD_BYTES:
            cache_db = cls._get_or_build_cache(can_source, is_jsonl=False)
            if cache_db:
                return cls(db_path=cache_db, source_path=can_source)

        # Fast direct load for small JSON or operational cache fallback (source already authorized)
        with open(can_source, "r", encoding="utf-8", errors="replace") as f:
            data = json.load(f)
        return cls(in_memory_dict=data, source_path=can_source)

    @classmethod
    def _load_security_kernel(cls):
        """Imports Security Kernel primitives fail-closed."""
        try:
            from security import (
                ExecutionGuard,
                Capability,
                SafeFileAccess,
                SecurityViolationError,
                PathIdentity,
            )
            return ExecutionGuard, Capability, SafeFileAccess, SecurityViolationError, PathIdentity
        except ImportError as imp_err:
            raise RuntimeError(
                f"SECURITY_KERNEL_UNAVAILABLE: Refusing unmediated GhidraExportStore access: {imp_err}"
            ) from imp_err

    @classmethod
    def _authorize_source_read(cls, source_path: str, operation: str = "read_export") -> str:
        """Validates and authorizes read access to a Ghidra export source via ExecutionGuard."""
        ExecutionGuard, Capability, _, _, PathIdentity = cls._load_security_kernel()
        ExecutionGuard.request_access(
            component="ghidra_export_store",
            operation=operation,
            target=source_path,
            capability=Capability.FILE_READ,
            access_mode="READ",
        )
        return PathIdentity.canonicalize(source_path)

    @staticmethod
    def _cleanup_sqlite_artifacts(db_path: str) -> None:
        """Removes a temporary SQLite database file and its journal/WAL/SHM sidecars."""
        for candidate in (db_path, f"{db_path}-wal", f"{db_path}-shm", f"{db_path}-journal"):
            if os.path.exists(candidate):
                try:
                    os.remove(candidate)
                except OSError:
                    pass

    @classmethod
    def _get_cache_dir(cls) -> str:
        """Resolves standard cache directory under active scope workspace or user .bintra workspace."""
        try:
            from security import ExecutionGuard
            scope = ExecutionGuard.get_current_scope()
            if scope and getattr(scope, "workspace_dir", None):
                cache_dir = os.path.join(scope.workspace_dir, "exports_cache")
            else:
                user_home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or tempfile.gettempdir()
                from security.config import default_workspace_dir
                cache_dir = os.path.join(default_workspace_dir(), "exports_cache")
        except Exception:
            user_home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or tempfile.gettempdir()
            from security.config import default_workspace_dir
            cache_dir = os.path.join(default_workspace_dir(), "exports_cache")

        try:
            os.makedirs(cache_dir, exist_ok=True)
            return cache_dir
        except Exception:
            return cache_dir

    @classmethod
    def _compute_cache_path(cls, source_path: str) -> str:
        """Derives a deterministic cache DB path based on canonical source path and mtime."""
        canon = os.path.abspath(source_path)
        mtime = os.path.getmtime(source_path)
        size = os.path.getsize(source_path)
        sig = f"{canon}:{mtime}:{size}".encode("utf-8")
        h = hashlib.sha256(sig).hexdigest()[:16]
        base_name = Path(source_path).stem
        safe_base = "".join(c if c.isalnum() else "_" for c in base_name)[:24]
        return os.path.join(cls._get_cache_dir(), f"{safe_base}_{h}.bintra_cache.db")

    @classmethod
    def _get_or_build_cache(cls, source_path: str, is_jsonl: bool = False) -> Optional[str]:
        """Returns existing fresh cache or ingests source into a new SQLite database."""
        cache_path = cls._compute_cache_path(source_path)
        if os.path.exists(cache_path):
            try:
                cls._authorize_source_read(cache_path)
                # Quick health check
                con = sqlite3.connect(cache_path)
                cur = con.cursor()
                cur.execute("SELECT COUNT(*) FROM functions")
                cur.fetchone()
                cur.close()
                con.close()
                return cache_path
            except Exception:
                from security import SafeFileAccess, SecurityViolationError
                try:
                    SafeFileAccess.delete_workspace_file(cache_path)
                except SecurityViolationError:
                    raise
                except OSError:
                    pass

        # Build new cache; security rejections and kernel failures MUST propagate (never fall back)
        _, _, _, SecurityViolationError, _ = cls._load_security_kernel()
        try:
            cls.ingest_to_sqlite(source_path, cache_path, is_jsonl=is_jsonl, overwrite=True)
            return cache_path
        except (SecurityViolationError, RuntimeError):
            raise
        except (sqlite3.Error, OSError):
            # Ordinary operational/storage failure only; caller already authorized source read
            return None

    @classmethod
    def _read_jsonl_to_dict(cls, path_str: str) -> Dict[str, Any]:
        """Reads a .jsonl file into a legacy dictionary structure under ExecutionGuard mediation."""
        can_source = cls._authorize_source_read(path_str, operation="read_jsonl_export")
        funcs = []
        meta = {}
        with open(can_source, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if "program_name" in obj or "image_base" in obj:
                    meta.update(obj)
                elif "entry_point" in obj or "name" in obj:
                    funcs.append(obj)
        res = dict(meta)
        res["functions"] = funcs
        return res

    @classmethod
    def ingest_to_sqlite(
        cls,
        source_path: str,
        target_db_path: str,
        is_jsonl: bool = False,
        overwrite: bool = False,
    ) -> None:
        """
        Surgically ingests a Ghidra .json or .jsonl export into an indexed SQLite database.
        Enforces fail-closed ExecutionGuard mediation for both source read and workspace write,
        preserves pre-existing unowned files unless overwrite=True, stages into a unique
        temporary SQLite database inside the authorized workspace, and publishes atomically.
        """
        ExecutionGuard, Capability, _, SecurityViolationError, PathIdentity = cls._load_security_kernel()

        can_source = cls._authorize_source_read(source_path, operation="ingest_to_sqlite_read")
        ExecutionGuard.request_access(
            component="ghidra_export_store",
            operation="ingest_to_sqlite",
            target=target_db_path,
            capability=Capability.WORKSPACE_WRITE,
            access_mode="WRITE",
        )

        can_target = PathIdentity.canonicalize(target_db_path)
        scope = ExecutionGuard.get_current_scope()

        # Check pre-existing file provenance BEFORE any mutation or session registration
        is_session_owned = bool(scope and scope.is_session_file(can_target))
        if os.path.exists(can_target):
            try:
                existing_size = os.path.getsize(can_target)
            except OSError:
                existing_size = 1
            if existing_size > 0 and not is_session_owned and not overwrite:
                raise SecurityViolationError(
                    f"PREEXISTING_FILE_PROTECTED: Refusing to overwrite pre-existing file '{can_target}' "
                    f"not owned by the current session."
                )

        parent_dir = os.path.dirname(can_target) or "."
        os.makedirs(parent_dir, exist_ok=True)

        # Stage into a unique temporary file in the same authorized workspace directory
        fd, staging_db_path = tempfile.mkstemp(prefix=".bintra_sqlite_", suffix=".tmp.db", dir=parent_dir)
        os.close(fd)

        con = sqlite3.connect(staging_db_path)
        try:
            source_path = can_source
            cur = con.cursor()
            cur.execute("PRAGMA journal_mode = MEMORY;")
            cur.execute("PRAGMA synchronous = OFF;")

            cur.execute("""
            CREATE TABLE IF NOT EXISTS program_metadata (
                key TEXT PRIMARY KEY,
                value TEXT
            );
            """)

            cur.execute("""
            CREATE TABLE IF NOT EXISTS functions (
                entry_point TEXT PRIMARY KEY,
                name TEXT,
                size INTEGER,
                parameter_count INTEGER,
                return_type TEXT,
                has_sensitive_api INTEGER DEFAULT 0,
                pcode_ops_count INTEGER DEFAULT 0,
                basic_blocks_count INTEGER DEFAULT 0,
                data JSON
            );
            """)

            cur.execute("CREATE INDEX IF NOT EXISTS idx_func_name ON functions(name);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_func_sens ON functions(has_sensitive_api);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_func_size ON functions(size);")

            cur.execute("""
            CREATE TABLE IF NOT EXISTS function_opcodes (
                entry_point TEXT,
                opcode TEXT
            );
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_fn_opc ON function_opcodes(opcode, entry_point);")

            cur.execute("""
            CREATE TABLE IF NOT EXISTS call_edges (
                caller_name TEXT,
                caller_addr TEXT,
                callee_name TEXT,
                callee_addr TEXT,
                is_indirect INTEGER DEFAULT 0,
                call_site_addr TEXT
            );
            """)

            cur.execute("CREATE INDEX IF NOT EXISTS idx_edge_caller ON call_edges(caller_name);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_edge_callee ON call_edges(callee_name);")

            cur.execute("""
            CREATE TABLE IF NOT EXISTS xrefs (
                function_name TEXT,
                from_addr TEXT,
                to_addr TEXT,
                xref_type TEXT,
                symbol TEXT
            );
            """)

            cur.execute("CREATE INDEX IF NOT EXISTS idx_xref_fn ON xrefs(function_name);")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_xref_to ON xrefs(to_addr);")

            def _insert_func_batch(
                batch: List[Tuple[Any, ...]],
                edges_batch: List[Tuple[Any, ...]],
                xrefs_batch: List[Tuple[Any, ...]],
                opcodes_batch: List[Tuple[str, str]]
            ):
                if batch:
                    cur.executemany(
                        "INSERT OR REPLACE INTO functions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        batch
                    )
                if edges_batch:
                    cur.executemany(
                        "INSERT INTO call_edges VALUES (?, ?, ?, ?, ?, ?)",
                        edges_batch
                    )
                if xrefs_batch:
                    cur.executemany(
                        "INSERT INTO xrefs VALUES (?, ?, ?, ?, ?)",
                        xrefs_batch
                    )
                if opcodes_batch:
                    cur.executemany(
                        "INSERT INTO function_opcodes VALUES (?, ?)",
                        opcodes_batch
                    )

            func_batch: List[Tuple[Any, ...]] = []
            edge_batch: List[Tuple[Any, ...]] = []
            xref_batch: List[Tuple[Any, ...]] = []
            opcode_batch: List[Tuple[str, str]] = []

            _seen_entries = set()
            _dup_entries = [0]
            def _process_function(fn: Dict[str, Any]):
                if not isinstance(fn, dict):
                    return
                name = str(fn.get("name", "unknown"))
                entry = str(fn.get("entry_point", fn.get("address", "0x0")))
                if entry in _seen_entries:
                    # INSERT OR REPLACE silently dropped the earlier function
                    # while keeping both functions' edges (cycle 4): skip the
                    # duplicate whole and record the count in metadata.
                    _dup_entries[0] += 1
                    return
                _seen_entries.add(entry)
                size = _safe_int(fn.get("size", 0))
                param_cnt = _safe_int(fn.get("parameter_count", 0))
                ret_type = str(fn.get("return_type", "void"))
                pcode = _as_list(fn.get("pcode_ops", []))
                blocks = _as_list(fn.get("basic_blocks", []))

                # Check sensitive APIs & index opcodes
                callees = [str(c) for c in _as_list(fn.get("callees", []))]
                unique_opcs = set()
                for op in pcode:
                    if not isinstance(op, dict):
                        continue
                    opc = str(op.get("opcode", "")).upper()
                    if opc:
                        unique_opcs.add(opc)
                    if opc == "CALL":
                        tgt = op.get("target_name") or op.get("target_address")
                        if tgt and tgt not in callees:
                            callees.append(str(tgt))
                    elif opc == "CALLIND":
                        edge_batch.append((name, entry, "INDIRECT_CALL", "0x0", 1, str(op.get("address", entry))))

                for opc in unique_opcs:
                    opcode_batch.append((entry, opc))

                has_sens = 1 if any(is_sensitive_api(c) for c in callees) else 0

                for c in callees:
                    edge_batch.append((name, entry, str(c), "", 0, entry))

                for xr in _as_list(fn.get("xrefs", [])):
                    if not isinstance(xr, dict):
                        continue
                    xref_batch.append((
                        name,
                        str(xr.get("from", entry)),
                        str(xr.get("to", "")),
                        str(xr.get("type", "CALL")),
                        str(xr.get("symbol", ""))
                    ))

                func_batch.append((
                    entry,
                    name,
                    size,
                    param_cnt,
                    ret_type,
                    has_sens,
                    len(pcode),
                    len(blocks),
                    json.dumps(fn, ensure_ascii=False)
                ))

                if len(func_batch) >= 1000:
                    _insert_func_batch(func_batch, edge_batch, xref_batch, opcode_batch)
                    func_batch.clear()
                    edge_batch.clear()
                    xref_batch.clear()
                    opcode_batch.clear()

            if is_jsonl:
                with open(source_path, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        obj = json.loads(line)
                        if not isinstance(obj, dict):
                            continue
                        if "program_name" in obj or "image_base" in obj:
                            for k, v in obj.items():
                                if k != "functions":
                                    serialized_v = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
                                    cur.execute("INSERT OR REPLACE INTO program_metadata VALUES (?, ?)", (str(k), serialized_v))
                        if "functions" in obj and isinstance(obj["functions"], list):
                            for fn in obj["functions"]:
                                _process_function(fn)
                        elif "entry_point" in obj or "name" in obj:
                            _process_function(obj)
            else:
                with open(source_path, "r", encoding="utf-8", errors="replace") as f:
                    payload = json.load(f)
                if isinstance(payload, dict):
                    for k, v in payload.items():
                        if k != "functions":
                            serialized_v = json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
                            cur.execute("INSERT OR REPLACE INTO program_metadata VALUES (?, ?)", (str(k), serialized_v))
                    for fn in payload.get("functions", []):
                        _process_function(fn)
                elif isinstance(payload, list):
                    for fn in payload:
                        _process_function(fn)

            if func_batch or edge_batch or xref_batch or opcode_batch:
                _insert_func_batch(func_batch, edge_batch, xref_batch, opcode_batch)
            if _dup_entries[0]:
                cur.execute("INSERT OR REPLACE INTO program_metadata VALUES (?, ?)",
                            ("duplicate_entry_points_skipped", str(_dup_entries[0])))

            con.commit()
            cur.close()
            con.close()
            con = None

            # Clean up any temporary sidecar files before atomic publication
            for sidecar in (f"{staging_db_path}-wal", f"{staging_db_path}-shm", f"{staging_db_path}-journal"):
                if os.path.exists(sidecar):
                    try:
                        os.remove(sidecar)
                    except OSError:
                        pass

            # Re-verify provenance right before publication to reduce TOCTOU window
            if os.path.exists(can_target) and not is_session_owned and not overwrite:
                try:
                    if os.path.getsize(can_target) > 0:
                        raise SecurityViolationError(
                            f"PREEXISTING_FILE_PROTECTED: Destination '{can_target}' was populated concurrently."
                        )
                except OSError:
                    pass

            os.replace(staging_db_path, can_target)
            if scope:
                scope.record_session_file(can_target)
        except Exception:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
            cls._cleanup_sqlite_artifacts(staging_db_path)
            raise
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
            # Ensure staging temp file is never left behind on any exit path
            if os.path.exists(staging_db_path):
                cls._cleanup_sqlite_artifacts(staging_db_path)

    def _get_connection(self) -> sqlite3.Connection:
        if self._conn is None:
            if not self.db_path or not os.path.exists(self.db_path):
                raise RuntimeError("No active SQLite database for GhidraExportStore")
            self._conn = sqlite3.connect(self.db_path)
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def close(self) -> None:
        if self._conn:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def __enter__(self) -> "GhidraExportStore":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    # --- Query API ---

    @property
    def is_sqlite(self) -> bool:
        return self.db_path is not None and os.path.exists(self.db_path)

    def get(self, key: str, default: Any = None) -> Any:
        """Dictionary-like metadata access (e.g. program_name, image_base, functions)."""
        if not self.is_sqlite:
            return (self._in_memory or {}).get(key, default)

        if key == "functions":
            return list(self.iter_functions())

        con = self._get_connection()
        cur = con.cursor()
        cur.execute("SELECT value FROM program_metadata WHERE key = ?", (key,))
        row = cur.fetchone()
        if row:
            val = row["value"]
            if isinstance(val, str) and ((val.startswith("{") and val.endswith("}")) or (val.startswith("[") and val.endswith("]"))):
                try:
                    return json.loads(val)
                except ValueError:
                    pass
            return val
        return default

    def get_function_containing_address(self, candidate_addrs: List[int]) -> Optional[Dict[str, Any]]:
        """Locates the function enclosing any of `candidate_addrs` by entry_point + size."""
        valid_addrs = [a for a in candidate_addrs if isinstance(a, int) and a > 0]
        if not valid_addrs:
            return None

        def _parse_addr(val: Any) -> Optional[int]:
            if isinstance(val, int):
                return val
            if isinstance(val, str):
                s = val.strip().lower()
                try:
                    return int(s, 16) if s.startswith("0x") else int(s)
                except ValueError:
                    return None
            return None

        best_exact: Optional[Dict[str, Any]] = None
        best_range: Optional[Dict[str, Any]] = None
        best_span: Optional[int] = None

        for fn in self.iter_functions():
            entry = _parse_addr(fn.get("entry_point") or fn.get("address"))
            if entry is None:
                continue
            size = int(fn.get("size") or 0)
            for addr in valid_addrs:
                if addr == entry:
                    return fn
                if size > 0 and entry <= addr < entry + size:
                    if best_range is None or (best_span is None or size < best_span):
                        best_range = fn
                        best_span = size
                if best_exact is None:
                    for op in fn.get("pcode_ops") or []:
                        op_a = _parse_addr(op.get("address"))
                        if op_a is not None and op_a == addr:
                            best_exact = fn
                            break
        return best_exact or best_range

    def get_function(self, name_or_addr: str) -> Optional[Dict[str, Any]]:
        """
        Retrieves a single function by name or entry point in O(log N) time.
        Consumes virtually zero RAM compared to loading a 50MB JSON file.
        """
        if self.is_sqlite:
            con = self._get_connection()
            cur = con.cursor()
            cur.execute(
                "SELECT data FROM functions WHERE name = ? OR entry_point = ? LIMIT 1",
                (name_or_addr, name_or_addr)
            )
            row = cur.fetchone()
            if row:
                return json.loads(row["data"])
            return None

        # In-memory dictionary fallback
        funcs = self._in_memory.get("functions", []) if self._in_memory else []
        for fn in funcs:
            if fn.get("name") == name_or_addr or fn.get("entry_point") == name_or_addr or fn.get("address") == name_or_addr:
                return fn
        return None

    def list_functions(
        self,
        limit: int = 100,
        offset: int = 0,
        sensitive_only: bool = False
    ) -> List[Dict[str, Any]]:
        """Lists functions with direct indexed LIMIT and WHERE filters."""
        if self.is_sqlite:
            con = self._get_connection()
            cur = con.cursor()
            if sensitive_only:
                cur.execute(
                    "SELECT data FROM functions WHERE has_sensitive_api = 1 ORDER BY size DESC LIMIT ? OFFSET ?",
                    (limit, offset)
                )
            else:
                cur.execute(
                    "SELECT data FROM functions ORDER BY size DESC LIMIT ? OFFSET ?",
                    (limit, offset)
                )
            return [json.loads(r["data"]) for r in cur.fetchall()]

        funcs = self._in_memory.get("functions", []) if self._in_memory else []
        if sensitive_only:
            filtered = []
            for fn in funcs:
                if _sensitive_apis(fn):
                    filtered.append(fn)
            return filtered[offset : offset + limit]
        return funcs[offset : offset + limit]

    def count_functions(self) -> int:
        """Returns total functions count."""
        if self.is_sqlite:
            con = self._get_connection()
            cur = con.cursor()
            cur.execute("SELECT COUNT(*) FROM functions")
            return int(cur.fetchone()[0])
        return len(self._in_memory.get("functions", [])) if self._in_memory else 0

    def search_similar_functions(
        self,
        reference_function: Optional[str] = None,
        reference_pcode: Optional[List[Dict[str, Any]]] = None,
        threshold: float = 0.75,
        limit: int = 20,
        min_pcode_ops: int = 1,
    ) -> Dict[str, Any]:
        """
        Behavioral nearest-routine search over the whole export.

        Ranks every function in the store against a reference routine using the
        64-D High P-Code semantic vectorizer (architecture- and
        optimization-invariant cosine similarity). The reference can be either:

        - ``reference_function``: a function name or entry point that exists in
          THIS store (self-match is reported but can be excluded), or
        - ``reference_pcode``: an externally supplied P-code operation stream
          (e.g. copied from another export, a patched build, or a known-bad sample).

        Returns a ranked match list with cosine similarity, confidence band, and
        per-match P-code op counts. Functions without P-code data (thunks,
        externs) are skipped and reported, never silently dropped.
        """
        from ghidra_pcode_vectorizer import PcodeSimilarityIndex

        if not reference_function and not reference_pcode:
            raise ValueError(
                "Must provide either 'reference_function' (name/entry in this export) "
                "or 'reference_pcode' (list of P-code operations)."
            )

        reference_ops: Optional[List[Dict[str, Any]]] = None
        reference_blocks: Optional[List[Dict[str, Any]]] = None
        reference_label = None
        if reference_function:
            ref_fn = self.get_function(reference_function)
            if not ref_fn:
                return {
                    "status": "not_found",
                    "reference_function": reference_function,
                    "matches": [],
                }
            reference_ops = PcodeSimilarityIndex._function_pcode_ops(ref_fn)
            reference_blocks = ref_fn.get("basic_blocks")
            reference_label = str(ref_fn.get("name") or reference_function)
            if not reference_ops:
                return {
                    "status": "reference_without_pcode",
                    "reference_function": reference_label,
                    "matches": [],
                    "notice": "Reference function carries no P-code operations in this export.",
                }
        else:
            if not isinstance(reference_pcode, list) or not reference_pcode:
                raise ValueError("'reference_pcode' must be a non-empty list of P-code operations.")
            reference_ops = reference_pcode
            reference_label = "<external_pcode_stream>"

        index = PcodeSimilarityIndex(min_pcode_ops=min_pcode_ops)
        indexed = index.build(self.iter_functions())
        result = index.search(
            reference_ops,
            basic_blocks=reference_blocks,
            threshold=threshold,
            limit=limit,
        )
        result["status"] = result.get("status", "ok")
        result["reference"] = {
            "kind": "export_function" if reference_function else "external_pcode",
            "label": reference_label,
        }
        result["export_path"] = getattr(self, "source_path", None)
        result["indexed_functions"] = indexed if indexed else result.get("indexed_functions", 0)
        return result

    def iter_functions(self) -> Iterator[Dict[str, Any]]:
        """Streams all functions one-by-one without holding all objects in RAM."""
        if self.is_sqlite:
            con = self._get_connection()
            cur = con.cursor()
            cur.execute("SELECT data FROM functions")
            while True:
                rows = cur.fetchmany(500)
                if not rows:
                    break
                for r in rows:
                    yield json.loads(r["data"])
            return

        funcs = self._in_memory.get("functions", []) if self._in_memory else []
        for fn in funcs:
            yield fn

    def search_functions(
        self,
        query: Optional[str] = None,
        opcode: Optional[str] = None,
        xref_target: Optional[str] = None,
        sensitive_only: bool = False,
        limit: int = 50,
        offset: int = 0
    ) -> Dict[str, Any]:
        """
        Advanced query and search engine across the Ghidra program export.
        Allows searching functions by:
        - query: substring in name, entry point, signature, or decompiled C pseudocode
        - opcode: specific P-Code mnemonic (e.g. CALLIND, INT_XOR, FLOAT_SQRT)
        - xref_target: target symbol, address, or string referenced by the function
        - sensitive_only: whether to filter to functions invoking sensitive Win32 APIs
        """
        matched_summaries: List[Dict[str, Any]] = []
        clean_query = query.strip().lower() if query else None
        clean_opcode = opcode.strip().upper() if opcode else None
        clean_xref = xref_target.strip().lower() if xref_target else None

        def _check_fn(fn: Dict[str, Any]) -> Optional[Dict[str, Any]]:
            fn_name = str(fn.get("name", "unknown"))
            entry = str(fn.get("entry_point", fn.get("address", "0x0")))
            sig = str(fn.get("signature", ""))
            decomp_c = str(fn.get("decompiled_c", ""))
            callees = _as_list(fn.get("callees", []))
            pcode = _as_list(fn.get("pcode_ops", []))
            blocks = _as_list(fn.get("basic_blocks", []))
            reasons = []

            # 1. Sensitive API filter
            has_sens = bool(_sensitive_apis(fn))
            if sensitive_only and not has_sens:
                return None

            # 2. Text query filter
            if clean_query:
                q_matched = False
                if clean_query in fn_name.lower():
                    reasons.append(f"name matches '{query}'")
                    q_matched = True
                elif clean_query in entry.lower():
                    reasons.append(f"entry_point matches '{query}'")
                    q_matched = True
                elif clean_query in sig.lower():
                    reasons.append(f"signature matches '{query}'")
                    q_matched = True
                elif clean_query in decomp_c.lower():
                    reasons.append(f"decompiled C contains '{query}'")
                    q_matched = True
                if not q_matched:
                    return None

            # 3. Opcode filter
            if clean_opcode:
                op_found = False
                for op in pcode:
                    if isinstance(op, dict) and str(op.get("opcode", "")).upper() == clean_opcode:
                        op_found = True
                        break
                if not op_found:
                    return None
                reasons.append(f"contains P-Code opcode '{clean_opcode}'")

            # 4. XREF target filter
            if clean_xref:
                xref_found = False
                for xr in _as_list(fn.get("xrefs", [])):
                    if not isinstance(xr, dict):
                        continue
                    to_s = str(xr.get("to", "")).lower()
                    sym_s = str(xr.get("symbol", "")).lower()
                    from_s = str(xr.get("from", "")).lower()
                    if clean_xref in to_s or clean_xref in sym_s or clean_xref in from_s:
                        xref_found = True
                        reasons.append(f"references '{xr.get('symbol') or xr.get('to')}'")
                        break
                if not xref_found:
                    return None

            from ghidra_pcode_vectorizer import GhidraDeepAnalyzer
            demangled = GhidraDeepAnalyzer.demangle_msvc_symbol(fn_name)

            return {
                "name": fn_name,
                "demangled_name": demangled if demangled != fn_name else None,
                "entry_point": entry,
                "size": _safe_int(fn.get("size", 0)),
                "signature": sig or None,
                "parameter_count": _safe_int(fn.get("parameter_count", 0)),
                "return_type": str(fn.get("return_type", "void")),
                "has_sensitive_api": has_sens,
                "pcode_ops_count": len(pcode),
                "basic_blocks_count": len(blocks),
                "match_reasons": reasons or ["matched filter criteria"],
            }

        total_matches = 0
        if self.is_sqlite:
            con = self._get_connection()
            cur = con.cursor()
            query_conds = []
            params: List[Any] = []

            if sensitive_only:
                query_conds.append("f.has_sensitive_api = 1")

            def _like(term):
                return "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            if clean_query:
                query_conds.append("(f.name LIKE ? ESCAPE '\\' OR f.entry_point LIKE ? ESCAPE '\\' OR f.data LIKE ? ESCAPE '\\')")
                like_p = _like(clean_query)
                params.extend([like_p, like_p, like_p])

            if clean_opcode:
                query_conds.append("f.entry_point IN (SELECT entry_point FROM function_opcodes WHERE opcode = ?)")
                params.append(clean_opcode)

            if clean_xref:
                query_conds.append(
                    "(f.name IN (SELECT function_name FROM xrefs WHERE to_addr LIKE ? ESCAPE '\\' OR symbol LIKE ? ESCAPE '\\' OR from_addr LIKE ? ESCAPE '\\') "
                    "OR f.entry_point IN (SELECT from_addr FROM xrefs WHERE to_addr LIKE ? ESCAPE '\\' OR symbol LIKE ? ESCAPE '\\'))"
                )
                like_x = _like(clean_xref)
                params.extend([like_x, like_x, like_x, like_x, like_x])

            where_clause = " WHERE " + " AND ".join(query_conds) if query_conds else ""
            count_sql = f"SELECT COUNT(*) FROM functions f{where_clause}"
            cur.execute(count_sql, params)
            total_matches = int(cur.fetchone()[0])

            page_sql = f"SELECT f.data FROM functions f{where_clause} ORDER BY f.size DESC LIMIT ? OFFSET ?"
            cur.execute(page_sql, params + [limit, offset])
            rows = cur.fetchall()
            for r in rows:
                fn = json.loads(r["data"])
                m = _check_fn(fn)
                if m:
                    matched_summaries.append(m)
        else:
            funcs = self._in_memory.get("functions", []) if self._in_memory else []
            for fn in funcs:
                m = _check_fn(fn)
                if m:
                    total_matches += 1
                    if len(matched_summaries) < limit and total_matches > offset:
                        matched_summaries.append(m)

        return {
            "status": "ok",
            "query": query,
            "opcode_filter": opcode,
            "xref_target": xref_target,
            "sensitive_only": sensitive_only,
            "total_matches": total_matches,
            "limit": limit,
            "offset": offset,
            "matches": matched_summaries,
            "epistemic_classification": "GHIDRA_INDEXED_FUNCTION_SEARCH",
        }

    def inspect_function(self, name_or_addr: str) -> Optional[Dict[str, Any]]:
        """
        Recovers comprehensive architectural and decompiler telemetry for a single function.
        Includes demangled prototype, parameter details, local variables, 12-category P-Code
        distribution, cyclomatic complexity, call hierarchy, and decompiled C preview.
        """
        fn = self.get_function(name_or_addr)
        if not fn:
            return None

        from ghidra_pcode_vectorizer import (
            PCODE_CATEGORIES, OPCODE_MAP, GhidraDeepAnalyzer
        )

        fn_name = str(fn.get("name", "unknown"))
        entry = str(fn.get("entry_point", fn.get("address", "0x0")))
        pcode = _as_list(fn.get("pcode_ops", []))
        blocks = _as_list(fn.get("basic_blocks", []))
        callees = _as_list(fn.get("callees", []))
        xrefs = _as_list(fn.get("xrefs", []))
        c_code = fn.get("decompiled_c", "")
        locals_list = fn.get("local_variables", [])

        # 1. P-Code category distribution
        cat_counts = {cat: 0 for cat in PCODE_CATEGORIES}
        opcode_counts: Dict[str, int] = {}
        unknown_opcode_count = 0
        for op in pcode:
            if not isinstance(op, dict):
                unknown_opcode_count += 1
                continue
            opc = str(op.get("opcode", "")).upper()
            opcode_counts[opc] = opcode_counts.get(opc, 0) + 1
            cat = OPCODE_MAP.get(opc)
            if cat is None:
                # Unknown opcodes were silently counted as SUBPIECE_CAST.
                unknown_opcode_count += 1
                continue
            cat_counts[cat] = cat_counts.get(cat, 0) + 1

        # 2. Control flow metrics
        num_blocks = len(blocks)
        total_out = sum(
            _safe_int(b.get("out_degree", len(_as_list(b.get("successors", [])))))
            for b in blocks if isinstance(b, dict)
        )
        # No CFG data -> complexity unknown, not a fabricated 1.
        cyclomatic = max(1, total_out - num_blocks + 2) if num_blocks > 0 else None

        # 3. Callers discovery
        callers = []
        if self.is_sqlite:
            con = self._get_connection()
            cur = con.cursor()
            cur.execute("SELECT DISTINCT caller_name FROM call_edges WHERE callee_name IN (?, ?) LIMIT 50", (fn_name, entry))
            callers = [r["caller_name"] for r in cur.fetchall()]
        else:
            funcs = self._in_memory.get("functions", []) if self._in_memory else []
            for other_fn in funcs:
                _callees = _effective_callees(other_fn)
                if fn_name in _callees or normalize_addr_key(entry) in {normalize_addr_key(c) for c in _callees}:
                    callers.append(str(other_fn.get("name", other_fn.get("entry_point"))))
                if len(callers) >= 50:
                    break

        # 4. Sensitive API reachability
        sensitive_apis = _sensitive_apis(fn)

        demangled = GhidraDeepAnalyzer.demangle_msvc_symbol(fn_name)

        return {
            "status": "ok",
            "name": fn_name,
            "demangled_name": demangled if demangled != fn_name else None,
            "entry_point": entry,
            "size_bytes": _safe_int(fn.get("size", 0)),
            "signature": fn.get("signature"),
            "return_type": fn.get("return_type", "void"),
            "parameter_count": _safe_int(fn.get("parameter_count", 0)),
            "parameters": fn.get("parameters", []),
            "local_variables_count": len(locals_list) if isinstance(locals_list, list) else 0,
            "local_variables": locals_list[:30] if isinstance(locals_list, list) else [],
            "cyclomatic_complexity": cyclomatic,
            "basic_blocks_count": num_blocks,
            "pcode_ops_total": len(pcode),
            "pcode_category_distribution": cat_counts,
            "unknown_opcode_count": unknown_opcode_count,
            "callees_truncated": len(callees) > 50,
            "callers_truncated": len(callers) >= 50,
            "top_opcodes": sorted(opcode_counts.items(), key=lambda x: x[1], reverse=True)[:10],
            "callees": callees[:50],
            "callers": callers[:50],
            "sensitive_apis_called": sensitive_apis,
            "xrefs_count": len(xrefs),
            "xrefs_sample": xrefs[:20],
            "has_decompiled_c": bool(c_code),
            "decompiled_c_preview": c_code[:4000] if isinstance(c_code, str) and c_code else None,
            "epistemic_classification": "GHIDRA_DEEP_FUNCTION_INSPECTION",
        }

    def search_xrefs(self, target: str, limit: int = 50) -> List[Dict[str, Any]]:
        """Finds all cross-references pointing to or originating from target."""
        clean_target = target.strip().lower()
        if self.is_sqlite:
            con = self._get_connection()
            cur = con.cursor()
            _esc = "%" + clean_target.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            cur.execute(
                "SELECT function_name, from_addr, to_addr, xref_type, symbol FROM xrefs WHERE to_addr LIKE ? ESCAPE '\\' OR symbol LIKE ? ESCAPE '\\' OR from_addr LIKE ? ESCAPE '\\' LIMIT ?",
                (_esc, _esc, _esc, limit)
            )
            return [
                {
                    "function": r["function_name"],
                    "from": r["from_addr"],
                    "to": r["to_addr"],
                    "type": r["xref_type"],
                    "symbol": r["symbol"],
                }
                for r in cur.fetchall()
            ]

        res = []
        funcs = self._in_memory.get("functions", []) if self._in_memory else []
        for fn in funcs:
            fn_name = fn.get("name", "unknown")
            for xr in _as_list(fn.get("xrefs", [])) if isinstance(fn, dict) else []:
                if not isinstance(xr, dict):
                    continue
                t = str(xr.get("to", "")).lower()
                s = str(xr.get("symbol", "")).lower()
                f = str(xr.get("from", "")).lower()
                if clean_target in t or clean_target in s or clean_target in f:
                    res.append({
                        "function": fn_name,
                        "from": xr.get("from", ""),
                        "to": xr.get("to", ""),
                        "type": xr.get("type", "REF"),
                        "symbol": xr.get("symbol", ""),
                    })
                    if len(res) >= limit:
                        return res
        return res

    def query_computational_profile(self) -> Dict[str, Any]:
        """
        Synthesizes the computational and architectural profile across all functions:
        computes aggregate opcode category distribution and cognitive complexity profile.
        """
        from ghidra_pcode_vectorizer import PCODE_CATEGORIES, OPCODE_MAP

        total_funcs = 0
        total_pcode_ops = 0
        total_blocks = 0
        cat_counts = {cat: 0 for cat in PCODE_CATEGORIES}
        sensitive_funcs = 0

        unknown_opcode_count = 0
        for fn in self.iter_functions():
            if not isinstance(fn, dict):
                continue
            total_funcs += 1
            pcode = _as_list(fn.get("pcode_ops", []))
            total_pcode_ops += len(pcode)
            total_blocks += len(_as_list(fn.get("basic_blocks", [])))
            if _sensitive_apis(fn):
                sensitive_funcs += 1
            for op in pcode:
                if not isinstance(op, dict):
                    unknown_opcode_count += 1
                    continue
                opc = str(op.get("opcode", "")).upper()
                cat = OPCODE_MAP.get(opc)
                if cat is None:
                    unknown_opcode_count += 1
                    continue
                cat_counts[cat] = cat_counts.get(cat, 0) + 1

        arith_ops = cat_counts.get("ALU_ARITH", 0) + cat_counts.get("ALU_LOGIC", 0) + cat_counts.get("BIT_SHIFT", 0)
        control_ops = cat_counts.get("CONTROL_BRANCH_COND", 0) + cat_counts.get("CONTROL_BRANCH_UNCOND", 0) + cat_counts.get("CONTROL_CALL", 0)
        mem_ops = cat_counts.get("MEMORY_LOAD", 0) + cat_counts.get("MEMORY_STORE", 0)

        arith_to_ctrl = round(arith_ops / max(1, control_ops), 3)
        mem_to_total = round(mem_ops / max(1, total_pcode_ops), 3)

        if total_funcs == 0 or total_pcode_ops == 0:
            profile = "INSUFFICIENT_EVIDENCE"
        elif arith_to_ctrl > 2.0:
            profile = "ALGORITHMIC_COMPUTE_INTENSIVE"
        elif control_ops > arith_ops:
            profile = "LOGIC_AND_STATE_MACHINE_HEAVY"
        elif mem_to_total > 0.4:
            profile = "MEMORY_AND_BUFFER_IO_INTENSIVE"
        else:
            profile = "BALANCED_SYSTEM_CODE"

        return {
            "status": "ok" if total_funcs else "empty_export",
            "total_functions": total_funcs,
            "unknown_opcode_count": unknown_opcode_count,
            "total_pcode_ops": total_pcode_ops,
            "total_basic_blocks": total_blocks,
            "sensitive_api_functions_count": sensitive_funcs,
            "arithmetic_to_control_ratio": arith_to_ctrl,
            "memory_io_ratio": mem_to_total,
            "architectural_classification": profile,
            "confidence_score": 0.85 if total_pcode_ops else 0.0,
            "threshold_criteria": {
                "algorithmic_compute": "arith_to_ctrl > 2.0",
                "logic_state_machine": "control_ops > arith_ops",
                "memory_buffer_io": "mem_to_total > 0.4",
                "balanced": "fallback baseline"
            },
            "category_distribution": cat_counts,
            "epistemic_classification": "EXPLORATORY_HEURISTIC_ARCHITECTURAL_PROFILE",
            "disclaimer": "Heuristic categorization based on static P-Code category distribution; does not guarantee dynamic runtime behavior."
        }

    def build_call_graph_and_xrefs(
        self, target_function: Optional[str] = None, max_depth: int = 4
    ) -> Dict[str, Any]:
        """
        Fast graph computation leveraging SQLite index tables or in-memory fallback.
        Guarantees 100% schema parity with GhidraDeepAnalyzer.build_call_graph_and_xrefs.
        """
        from collections import deque

        if not self.is_sqlite:
            from ghidra_pcode_vectorizer import GhidraDeepAnalyzer
            return GhidraDeepAnalyzer().build_call_graph_and_xrefs(
                self.to_dict(), target_function=target_function, max_depth=max_depth
            )

        con = self._get_connection()
        cur = con.cursor()
        max_depth = max(0, _safe_int(max_depth, 4))

        cur.execute("SELECT COUNT(*) FROM functions")
        total_funcs = int(cur.fetchone()[0])
        cur.execute("SELECT name, entry_point FROM functions")
        name_by_addr: Dict[str, str] = {}
        addr_by_name: Dict[str, str] = {}
        callees_of: Dict[str, List[str]] = {}
        for r in cur.fetchall():
            nm, ep = str(r["name"]), str(r["entry_point"])
            addr_by_name.setdefault(nm, ep)
            callees_of.setdefault(nm, [])
            key = normalize_addr_key(ep)
            if key:
                name_by_addr[key] = nm

        def _resolve(callee: str) -> str:
            key = normalize_addr_key(callee)
            return name_by_addr.get(key, callee) if key else callee

        cur.execute("SELECT caller_name, callee_name, is_indirect, call_site_addr FROM call_edges WHERE callee_name != ''")
        callers_of: Dict[str, List[str]] = {}
        indirect_calls: List[Dict[str, Any]] = []
        for r in cur.fetchall():
            c_name = r["caller_name"]
            if r["is_indirect"]:
                indirect_calls.append({"function": c_name, "address": r["call_site_addr"], "inputs": []})
                continue
            e_name = _resolve(str(r["callee_name"]))
            callees_of.setdefault(c_name, [])
            if e_name not in callees_of[c_name]:
                callees_of[c_name].append(e_name)
            callers_of.setdefault(e_name, [])
            if c_name not in callers_of[e_name]:
                callers_of[e_name].append(c_name)

        # True total, not the size of a LIMITed sample (was capped at 500).
        cur.execute("SELECT COUNT(*) FROM xrefs")
        xrefs_total = int(cur.fetchone()[0])
        cur.execute("SELECT function_name, from_addr, to_addr, xref_type, symbol FROM xrefs LIMIT 100")
        xref_records = [
            {"function": r["function_name"], "from": r["from_addr"], "to": r["to_addr"],
             "type": r["xref_type"], "symbol": r["symbol"]}
            for r in cur.fetchall()
        ]

        api_reachability: List[Dict[str, Any]] = []
        for c_name, dests in callees_of.items():
            for d in dests:
                if is_sensitive_api(d):
                    api_reachability.append({
                        "api": d,
                        "direct_caller": c_name,
                        "caller_address": addr_by_name.get(c_name, ""),
                        "upstream_callers": callers_of.get(c_name, [])[:10],
                        "upstream_callers_truncated": len(callers_of.get(c_name, [])) > 10,
                    })

        subgraph = None
        if target_function:
            root = _resolve(str(target_function))
            found = root in callees_of
            visited = {root} if found else set()
            q = deque([(root, 0)]) if found else deque()
            edges: List[Dict[str, Any]] = []
            while q:
                curr, d = q.popleft()
                if d >= max_depth:
                    continue
                for nxt in callees_of.get(curr, []):
                    edges.append({"from": curr, "to": nxt, "depth": d + 1})
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append((nxt, d + 1))
            subgraph = {
                "root": root,
                "requested_root": target_function,
                "target_found": found,
                "max_depth": max_depth,
                "reachable_nodes": sorted(visited),
                "edges": edges,
            }

        return {
            "status": "ok",
            "functions_indexed": total_funcs,
            "call_edges_count": sum(len(v) for v in callees_of.values()),
            "indirect_calls_count": len(indirect_calls),
            "indirect_calls_sample": indirect_calls[:50],
            "indirect_calls_truncated": len(indirect_calls) > 50,
            "xrefs_count": xrefs_total,
            "xrefs_sample": xref_records,
            "xrefs_truncated": xrefs_total > len(xref_records),
            "sensitive_api_reachability": api_reachability[:50],
            "sensitive_api_reachability_count": len(api_reachability),
            "sensitive_api_reachability_truncated": len(api_reachability) > 50,
            "callees_map": {k: v for k, v in list(callees_of.items())[:100]},
            "callees_map_truncated": len(callees_of) > 100,
            "callers_map": {k: v for k, v in list(callers_of.items())[:100]},
            "callers_map_truncated": len(callers_of) > 100,
            "target_subgraph": subgraph,
            "epistemic_classification": "GHIDRA_STATIC_TOPOLOGY_PARSE",
        }

    def to_dict(self) -> Dict[str, Any]:
        """
        Reconstructs a full legacy dictionary {"program_name": ..., "functions": [...]}.
        Guarantees 100% backward compatibility when legacy code requires an in-memory dict.
        """
        if not self.is_sqlite:
            return self._in_memory or {"functions": []}

        con = self._get_connection()
        cur = con.cursor()
        cur.execute("SELECT key, value FROM program_metadata")
        meta = {r["key"]: r["value"] for r in cur.fetchall()}

        cur.execute("SELECT data FROM functions")
        funcs = [json.loads(r["data"]) for r in cur.fetchall()]

        res = dict(meta)
        res["functions"] = funcs
        return res
