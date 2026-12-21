"""Optional Windows platform observations. No raw disk reads or firmware writes."""
from collections import Counter
import ctypes as c
from ctypes import wintypes as w
import os
import re
import struct
from uuid import UUID

RSMB = 0x52534D42
ACPI = 0x41435049
FIELDS = {
    0: {4: "BIOSVendor", 5: "BIOSVersion", 8: "BIOSReleaseDate"},
    1: {4: "SystemManufacturer", 5: "SystemProductName"},
    2: {5: "BaseBoardProduct"},
}
CHECKABLE = frozenset("""
    APIC FACP HPET MCFG BGRT SSDT DSDT TPM2 WAET DBGP DMAR FPDT FIDT UEFI
    LPIT DBG2 NHLT ASF! SRAT SLIT PPTT SPCR GTDT IORT IVRS HEST BERT ERST
    HMAT NFIT PCCT WDAT WPBT TCPA SDEV CEDT
""".split())
ESP_TYPE = UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _error(exc):
    return {"reason": str(exc) if isinstance(exc, ValueError) else "windows_api_failed",
            "winerror": getattr(exc, "winerror", None)}


def _table(api, provider, signature=None):
    if signature is None:
        fn, args = api.EnumSystemFirmwareTables, [provider]
    else:
        fn, args = api.GetSystemFirmwareTable, [provider, signature]
    fn.argtypes = [w.DWORD] * len(args) + [c.c_void_p, w.DWORD]
    fn.restype = w.DWORD
    size = fn(*args, None, 0)
    if not size:
        raise c.WinError(c.get_last_error())
    _require(size <= 8 * 1024 * 1024, "table_too_large")
    buf = c.create_string_buffer(size)
    used = fn(*args, buf, size)
    if not used:
        raise c.WinError(c.get_last_error())
    _require(used == size, "table_size_changed")
    return buf.raw


def parse_smbios(raw):
    _require(len(raw) >= 12 and struct.unpack_from("<I", raw, 4)[0] == len(raw) - 8, "invalid_rsmb_size")
    counts = Counter()
    fields = {}
    pos = 8
    while pos < len(raw):
        _require(pos + 4 <= len(raw), "short_structure")
        kind, size = raw[pos:pos + 2]
        _require(size >= 4 and pos + size <= len(raw), "invalid_structure_size")
        end = raw.find(b"\0\0", pos + size)
        _require(end >= 0, "unterminated_strings")
        counts[kind] += 1
        if kind in FIELDS and counts[kind] == 1:
            strings = raw[pos + size:end].split(b"\0")
            for offset, name in FIELDS[kind].items():
                index = raw[pos + offset] if offset < size else 0
                if 0 < index <= len(strings):
                    value = strings[index - 1][:256].decode("utf8", "replace").strip()
                    if value:
                        fields[name] = value
        pos = end + 2
        if kind == 127:
            break
    return dict(version=f"{raw[1]}.{raw[2]}", structures=sum(counts.values()),
                type_counts={str(k): v for k, v in counts.items()}, fields=fields,
                end_marker=127 in counts)


def _registry(key, name):
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
        return winreg.QueryValueEx(handle, name)[0]


def _firmware(api):
    result = parse_smbios(_table(api, RSMB, 0))
    comparison = {}
    for offsets in FIELDS.values():
        for name in offsets.values():
            try:
                other = _registry(r"HARDWARE\DESCRIPTION\System\BIOS", name)
            except OSError:
                other = None
            value = result["fields"].get(name)
            if not value or not isinstance(other, str) or not other.strip():
                comparison[name] = "unknown"
            else:
                comparison[name] = "match" if value.casefold() == other.strip().casefold() else "mismatch"
    complete = result["end_marker"] and all(x == "match" for x in comparison.values())
    return dict(result, status="success" if complete else "partial", registry_comparison=comparison)


def _acpi(api):
    raw = _table(api, ACPI)
    _require(0 < len(raw) <= 16384 and len(raw) % 4 == 0, "invalid_acpi_inventory")
    counts = Counter(raw[i:i + 4] for i in range(0, len(raw), 4))
    rows = []
    valid = failed = unavailable = inventory_only = duplicates = 0
    for sig, count in counts.items():
        name = sig.decode("ascii", "replace")
        row = dict(signature=name, instances=count, validation="inventory_only")
        rows.append(row)
        if name not in CHECKABLE:
            inventory_only += count
            continue
        duplicates += count - 1
        try:
            data = _table(api, ACPI, int.from_bytes(sig, "little"))
            _require(len(data) >= 36 and data[:4] == sig and
                     struct.unpack_from("<I", data, 4)[0] == len(data), "invalid_header")
            good = sum(data) % 256 == 0
            row.update(length=len(data), revision=data[8], validation="valid" if good else "bad_checksum",
                       scope="first_instance" if count > 1 else "single")
            valid += int(good)
            failed += int(not good)
        except (OSError, ValueError) as exc:
            unavailable += 1
            row.update(validation="unavailable", **_error(exc))
    total = sum(counts.values())
    return dict(status="success" if valid == total else "partial", instances=total,
                checked_instances=valid + failed, valid_checksums=valid, invalid_checksums=failed,
                unchecked=dict(inventory_only=inventory_only, duplicate_instances=duplicates,
                               unavailable=unavailable), tables=rows)


def _ioctl(api, path, code):
    api.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    api.CreateFileW.restype = w.HANDLE
    api.CloseHandle.argtypes = [w.HANDLE]
    api.DeviceIoControl.argtypes = [w.HANDLE, w.DWORD, c.c_void_p, w.DWORD, c.c_void_p,
                                    w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
    handle = api.CreateFileW(path, 0, 3, None, 3, 0, None)
    if handle == w.HANDLE(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        buf, used = c.create_string_buffer(65536), w.DWORD()
        if not api.DeviceIoControl(handle, code, None, 0, buf, len(buf), c.byref(used), None):
            raise c.WinError(c.get_last_error())
        return buf.raw[:used.value]
    finally:
        api.CloseHandle(handle)


def _layout(api):
    drive = os.environ.get("SystemDrive", "")
    _require(re.fullmatch("[a-zA-Z]:", drive), "unknown_windows_volume")
    extents = _ioctl(api, "\\\\.\\" + drive, 0x560000)
    _require(len(extents) >= 32 and struct.unpack_from("<I", extents)[0] == 1, "ambiguous_disk_extents")
    disk = struct.unpack_from("<I", extents, 8)[0]
    layout = _ioctl(api, r"\\.\PhysicalDrive" + str(disk), 0x70050)
    _require(len(layout) >= 48, "short_disk_layout")
    style, count = struct.unpack_from("<II", layout)
    _require(style in (0, 1, 2) and count <= (len(layout) - 48) // 144, "invalid_disk_layout")
    result = dict(disk=disk, style=("MBR", "GPT", "RAW")[style], partition_entries=count)
    if style == 1:
        # PARTITION_INFORMATION_EX.Gpt.PartitionType, not the unique partition ID.
        result["efi_system_partitions"] = sum(
            layout[pos + 32:pos + 48] == ESP_TYPE for pos in range(48, 48 + count * 144, 144))
    return result


def _kernel_secure_boot():
    query = c.WinDLL("ntdll").NtQuerySystemInformation
    query.argtypes = [w.ULONG, c.c_void_p, w.ULONG, c.POINTER(w.ULONG)]
    query.restype = w.LONG
    flags, used = (c.c_ubyte * 2)(), w.ULONG()
    status = query(0x91, flags, len(flags), c.byref(used))
    if status:
        return {"status": "unavailable", "ntstatus": hex(status & 0xffffffff)}
    _require(used.value == 2 and all(v in (0, 1) for v in flags), "invalid_secure_boot_flags")
    return dict(status="success", enabled=bool(flags[0]), capable=bool(flags[1]))


def _boot_signatures(api):
    from ..signature_intelligence import WindowsSignatureIntelligence
    buf = c.create_unicode_buffer(32768)
    _require(0 < api.GetSystemWindowsDirectoryW(buf, len(buf)) < len(buf), "unknown_windows_directory")
    files = {}
    for relative in (r"Boot\EFI\bootmgfw.efi", r"System32\winload.efi"):
        path = os.path.join(buf.value, relative)
        try:
            _require(os.path.isfile(path), "file_unavailable")
            info = WindowsSignatureIntelligence._verify_win32_signature(
                path, check_catalog=False, verify_revocation=False)
            code = info.get("win32_status_code")
            trusted = code == "0x0" and info.get("is_verified") is True
            files[relative] = dict(validation="trusted" if trusted else
                                   "not_verified" if code else "unavailable", win32_status_code=code)
        except (OSError, ValueError) as exc:
            files[relative] = dict(validation="unavailable", **_error(exc))
    return dict(scope="windows_directory_copies", policy="embedded_authenticode_cache_only",
                revocation_checked=False, files=files)


def _boot_checks(api, result, issues):
    result["boot_chain_attested"] = None
    try:
        kernel = _kernel_secure_boot()
        result["secure_boot_kernel"] = kernel
        if kernel["status"] != "success":
            issues["secure_boot_kernel"] = kernel
        elif kernel["enabled"] and (not kernel["capable"] or result["mode"] == "BIOS"):
            issues["secure_boot_kernel"] = {"reason": "inconsistent_boot_flags"}
        elif result["secure_boot_registry"] is not None and kernel["enabled"] != result["secure_boot_registry"]:
            issues["secure_boot_kernel"] = {"reason": "registry_kernel_mismatch"}
    except (OSError, ValueError, AttributeError) as exc:
        issues["secure_boot_kernel"] = _error(exc)
    if result["mode"] == "UEFI":
        try:
            signatures = _boot_signatures(api)
            result["boot_signatures"] = signatures
            if any(item["validation"] != "trusted" for item in signatures["files"].values()):
                issues["boot_signatures"] = {"reason": "signature_verification_incomplete"}
        except (OSError, ValueError, AttributeError) as exc:
            issues["boot_signatures"] = _error(exc)


def _boot(api):
    result = {"mode": None, "windows_volume": None, "secure_boot_registry": None}
    issues = {}
    try:
        mode = w.DWORD()
        if not api.GetFirmwareType(c.byref(mode)):
            raise c.WinError(c.get_last_error())
        _require(mode.value in (1, 2), "unknown_firmware_type")
        result["mode"] = {1: "BIOS", 2: "UEFI"}[mode.value]
    except (OSError, ValueError, AttributeError) as exc:
        issues["mode"] = _error(exc)
    try:
        result["windows_volume"] = _layout(api)
    except (OSError, ValueError) as exc:
        issues["windows_volume"] = _error(exc)
    try:
        state = _registry(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled")
        _require(type(state) is int and state in (0, 1), "unknown_secure_boot_state")
        result["secure_boot_registry"] = bool(state)
    except (OSError, ValueError) as exc:
        issues["secure_boot_registry"] = _error(exc)
    _boot_checks(api, result, issues)
    unavailable = all(key in issues for key in ("mode", "windows_volume", "secure_boot_registry")) and (
        result.get("secure_boot_kernel", {}).get("status") != "success")
    return dict(result, issues=issues, status="unavailable" if unavailable else
                "partial" if issues else "success")


def collect(name):
    try:
        return {"boot": _boot, "firmware": _firmware, "acpi": _acpi}[name](
            c.WinDLL("kernel32", use_last_error=True))
    except (OSError, ValueError, AttributeError) as exc:
        return dict(status="unavailable", **_error(exc))
