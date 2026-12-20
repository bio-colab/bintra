"""Read-only Windows regression against the supplied TinyRetroPad revision."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from binary_neural_engine import BinaryFormatInspector as Inspector
from mcp_server import BintraMcpServer

EXE = "3079f188d92f99e7f7c807c367c2af4d3f78a547e6c2813eddf18346bc01c578"
ASM = "7c884a8e21d92b346c73e5a04f9bbd356d1bc48c1ad180b0132d85799d2fcdbc"


def member(archive, name, digest):
    info = archive.getinfo("TinyRetroPad-main/" + name)
    if info.file_size > 100_000:
        raise ValueError(name)
    data = archive.read(info)
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("revision_mismatch:" + name)
    return data


def windows_matches(path, raw):
    import ctypes as c
    import msvcrt
    from ctypes.wintypes import DWORD, HANDLE

    dll = c.WinDLL("kernel32", use_last_error=True)
    create = dll.CreateFileMappingW
    create.argtypes = [HANDLE, c.c_void_p, DWORD, DWORD, DWORD, c.c_wchar_p]
    create.restype = HANDLE
    view = dll.MapViewOfFile
    view.argtypes = [HANDLE, DWORD, DWORD, DWORD, c.c_size_t]
    view.restype = c.c_void_p
    dll.CloseHandle.argtypes = [HANDLE]
    dll.UnmapViewOfFile.argtypes = [c.c_void_p]
    with path.open("rb") as stream:
        # SEC_IMAGE_NO_EXECUTE | PAGE_READONLY
        handle = create(msvcrt.get_osfhandle(stream.fileno()), None, 0x11000002, 0, 0, None)
        if not handle:
            raise c.WinError(c.get_last_error())
        try:
            address = view(handle, 4, 0, 0, len(raw))
            if not address:
                raise c.WinError(c.get_last_error())
            try:
                return c.string_at(address, len(raw)) == raw
            finally:
                dll.UnmapViewOfFile(address)
        finally:
            dll.CloseHandle(handle)


def source_reference(source):
    code = [line.split(b";")[0].split() for line in source.splitlines()]
    calls = ("LoadLibraryA", "GetOpenFileNameA", "GetSaveFileNameA", "ReadFile", "WriteFile")
    witnesses = {api: any(len(row) == 2 and row[0] == b"call"
                          and row[1].startswith(b"[_imp__" + api.encode() + b"@")
                          for row in code) for api in calls}
    witnesses["rich_edit_class"] = any(row[:2] == [b"EditClass", b"db"]
                                       and b'"RICHEDIT50W",0' in row for row in code)
    # Record source order only. Branches and runtime outcomes remain unobserved.
    paths = {}
    for proc, steps in {
        "LoadStartupFile": (b"call _imp__ReadFile@20", b"call _imp__SetWindowTextA@8"),
        "SaveFile": (b"push WM_GETTEXT", b"call _imp__WriteFile@20"),
    }.items():
        start = next(i for i, row in enumerate(code) if row[:2] == [proc.encode(), b"proc"])
        end = next(i for i, row in enumerate(code) if row[:2] == [proc.encode(), b"endp"])
        lines = []
        for step in steps:
            op, arg = step.split()
            target = [op, b"[" + arg + b"]" if op == b"call" else arg]
            lines.append(next(i + 1 for i in range(start, end) if code[i] == target))
        paths[proc] = dict(zip((step.decode() for step in steps), lines))
    return witnesses, paths


def run(archive_path):
    with zipfile.ZipFile(archive_path) as archive:
        raw = member(archive, "trpad.exe", EXE)
        source = member(archive, "trpad.asm", ASM)
    os.environ["BINTRA_REPORT_GROUPS"] = "all"
    os.environ["BINTRA_REPORT_VERSION"] = "1"
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "trpad.exe"
        path.write_bytes(raw)
        mapped = windows_matches(path, raw)
        cli = json.loads(subprocess.check_output(
            [sys.executable, "-B", str(ROOT / "src/cli.py"), "inspect", "--file", str(path)],
            cwd=ROOT, timeout=60))
        server = BintraMcpServer()

        def inspect(**options):
            return server.handle_tools_call({
                "name": "bintra_inspect_binary",
                "arguments": {"file_path": str(path), **options},
                "_meta": {"bintra/agent-v1": True},
            })["structuredContent"]

        mcp = inspect()
        imports = inspect(imports_only=True)
        unchanged = path.read_bytes() == raw

    # Score binary-only predictions before consulting source-level witnesses.
    expected = {"sha256": EXE, "file_size": len(raw), "format": "PE",
                "machine": "i386 (x86)", "subsystem": 2, "sections_count": 0,
                "entry_point_rva": "0x5c", "entry_point_file_offset": "0x5c",
                "address_mapping": "INFERRED_FLAT_PE32", "flat_file_span": len(raw)}
    checks = {"windows_image_matches_file": mapped, "target_unchanged": unchanged}
    for name, result in (("cli", cli), ("mcp", mcp)):
        data = result["data"]
        checks[name + "_layout"] = all(data.get(k) == v for k, v in expected.items())
        checks[name + "_scope"] = (
            result["execution"] == "completed" and result["coverage"] == "partial"
            and {"code": "pe_no_sections"} in result["issues"]
            and {"address_mapping_inferred", "runtime_dependencies_unverified"}
            <= set(result.get("limits", [])))
        checks[name + "_roundtrip"] = all(
            Inspector.rva_to_offset(data, i) == Inspector.offset_to_rva(data, i) == i
            for i in range(len(raw)))
    checks["imports_scope"] = (
        imports["execution"] == "completed"
        and imports["data"].get("scope") == "STATIC_PE_IMPORT_NAMES"
        and imports["data"].get("import_names") == imports["data"].get("delay_import_names") == []
        and "runtime_dependencies_unverified" in imports.get("limits", []))
    witnesses, paths = source_reference(source)
    checks["source_order"] = all(a < b for a, b in (p.values() for p in paths.values()))
    checks["source_witnesses"] = all(witnesses.values())
    return {"case": "tinyretropad", "binary_sha256": EXE, "source_sha256": ASM,
            "checks": checks, "observed": {k: cli["data"].get(k) for k in expected},
            "source_only": witnesses, "source_lines": paths, "runtime_behavior": "unverified",
            "passed": all(checks.values())}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("archive", type=Path)
    result = run(parser.parse_args().archive)
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["passed"] else 1)
