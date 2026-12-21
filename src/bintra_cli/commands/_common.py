"""Shared helpers for CLI handlers: argv normalisation, write-path guarding, summary views.

Canonical file argument (weakness roadmap item 1): every command with a primary
file target accepts ``--file``; legacy spellings (``--binary``/``--input``/
``--model``/``--dmp``/``--target``/positional) stay as aliases. Declared
exceptions, where ``--file`` would be ambiguous or wrong: peer-file diffs
(``diff``/``diff-weights``/``verify-behavior`` use ``--baseline``/``--patched``;
``diff-binaries`` uses ``--baseline``/``--target``), ``sig-audit`` (a directory,
``--dir``), ``pointer-scan`` (``--target`` is an address), hex-input matchers
(``match``/``match-functions``/``match-pcode``), ``synthesize-weights``
(output only), ``ghidra-bridge`` annotate-* (no primary file), ``mem-scan``
``--session-file`` (state file; PID is primary) and ``proc-modules``
``--module`` (name filter, not a path). Secondary files keep semantic names
(``--dmp``, ``--ghidra``, ``--pcode-file``, ``--compare-with``, ``--output``).
"""
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple


def rename_flag(argv: List[str], aliases: Sequence[str], canonical: str) -> None:
    """Rewrites the first present alias of `canonical` in-place (no-op if `canonical` is present).

    Handles both ``--alias value`` and ``--alias=value`` spellings.
    """
    if any(a == canonical or a.startswith(canonical + "=") for a in argv):
        return
    for alt in aliases:
        for i, a in enumerate(argv):
            if a == alt:
                argv[i] = canonical
                return
            if a.startswith(alt + "="):
                argv[i] = canonical + a[len(alt):]
                return


def flag_value(argv: Sequence[str], flag: str) -> Optional[str]:
    """Value of `flag` in either ``--flag value`` or ``--flag=value`` form, else None."""
    for i, a in enumerate(argv):
        if a == flag:
            return argv[i + 1] if i + 1 < len(argv) else None
        if a.startswith(flag + "="):
            return a[len(flag) + 1:]
    return None


def first_flag_value(argv: Sequence[str], flags: Sequence[str]) -> Optional[str]:
    """First present value among alias spellings of one argument, else None."""
    for flag in flags:
        value = flag_value(argv, flag)
        if value is not None:
            return value
    return None


def guard_output_path(source: Optional[str], output: str, operation: str, in_place_message: str) -> None:
    """
    Enforces the write policy for CLI commands that produce a file:
      - never the source file itself (TARGET_WRITE_FORBIDDEN),
      - never inside an analysis target's directory tree,
      - always inside the authorised workspace,
    and records the mediated WORKSPACE_WRITE decision.
    """
    from security import Capability, ExecutionGuard, OutOfScopeError, PathIdentity, TargetMutationError

    if source and PathIdentity.is_same_file(source, output):
        raise TargetMutationError(in_place_message)
    scope = ExecutionGuard.get_current_scope()
    if scope and scope.is_target_directory(output):
        raise TargetMutationError(scope.target_directory_violation_message(output))
    if not scope.is_inside_workspace(output):
        raise OutOfScopeError(
            f"WRITE_OUTSIDE_WORKSPACE: Output path '{output}' is outside authorized workspace '{scope.workspace_dir}'."
        )
    ExecutionGuard.request_access(
        component="cli",
        operation=operation,
        target=output,
        capability=Capability.WORKSPACE_WRITE,
        access_mode="WRITE",
    )


def parse_int_arg(raw: object, flag_name: str) -> int:
    """Parse decimal or 0x-prefixed hex integer CLI arguments, rejecting booleans and blanks."""
    if isinstance(raw, bool):
        raise ValueError(f"Invalid integer value for '{flag_name}': boolean {raw!r} is not accepted.")
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            raise ValueError(f"Empty integer value for '{flag_name}'.")
        try:
            return int(stripped, 0)
        except ValueError as exc:
            raise ValueError(f"Invalid integer value for '{flag_name}': {raw!r}") from exc
    raise ValueError(f"Invalid integer value for '{flag_name}': expected int or hex/decimal string, got {type(raw).__name__}.")


def validate_port(port: object) -> int:
    """Validate that a TCP port argument falls within 1..65535."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid TCP port {port!r}: expected an integer between 1 and 65535.")
    return port


# --- Summary views (weakness roadmap item 2) ---------------------------------
# ``--summary`` keeps counts, identities and verdicts, projects sample lists to
# identifying fields, and declares every omission in the ``omissions`` field so
# a summary can never be mistaken for the full report.

_SUMMARY_ID_KEYS = (
    "name", "service_name", "driver_name", "executable_name", "process_id", "pid",
    "type", "state", "status", "class", "working_set_mb", "thread_count",
    "bound_device_count", "problem_count", "device_count", "local_address",
    "remote_address",
)
_SUMMARY_SCALAR_LIST_MAX = 20
_SUMMARY_TEXT_MAX = 240


def add_summary_argument(parser: Any) -> None:
    """Adds the consistent ``--summary`` flag (declared omissions, compact JSON)."""
    parser.add_argument(
        "--summary", action="store_true",
        help="Summary view: counts/identities only, sample-list detail omitted "
             "and declared in the 'omissions' field (compact JSON)",
    )


def _summarize_value(value: Any, path: str, omissions: List[str]) -> Any:
    if isinstance(value, dict):
        return {k: _summarize_value(v, f"{path}.{k}" if path else k, omissions)
                for k, v in value.items()}
    if isinstance(value, list):
        if all(not isinstance(v, (dict, list)) for v in value):
            if len(value) <= _SUMMARY_SCALAR_LIST_MAX:
                return list(value)
            omissions.append(
                f"{path}: {len(value)} scalar items truncated to first 5 in summary")
            return {"count": len(value), "sample": list(value[:5])}
        if value and all(isinstance(v, dict) for v in value):
            present = [k for k in _SUMMARY_ID_KEYS if any(k in v for v in value)]
            dropped = sorted({k for v in value for k in v} - set(present))
            if present:
                if dropped:
                    omissions.append(
                        f"{path}: {len(value)} items projected to {present}; "
                        f"omitted fields: {dropped}")
                return [{k: v[k] for k in present if k in v} for v in value]
            omissions.append(
                f"{path}: {len(value)} items replaced by count only; "
                f"omitted fields: {dropped}")
            return {"count": len(value)}
        return [_summarize_value(v, f"{path}[]", omissions) for v in value]
    if isinstance(value, str) and len(value) > _SUMMARY_TEXT_MAX:
        omissions.append(f"{path}: text of {len(value)} chars truncated in summary")
        return value[:_SUMMARY_TEXT_MAX] + "..."
    return value


def summarize_report(report: Any) -> Dict[str, Any]:
    """Returns the summary view of a report dict with declared ``omissions``."""
    omissions: List[str] = []
    summary = _summarize_value(report, "", omissions)
    if not isinstance(summary, dict):
        summary = {"result": summary}
    summary["summary"] = True
    summary["omissions"] = omissions
    return summary


def print_report(report: Any, summary: bool = False) -> None:
    """Prints a report as indented JSON, or its compact summary view."""
    if summary:
        print(json.dumps(summarize_report(report), separators=(",", ":"),
                         ensure_ascii=False, default=str))
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False, default=str))
