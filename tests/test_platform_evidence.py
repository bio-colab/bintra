import os
import struct
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from bintra_reporting.contract import report
from windows_intelligence.evidence_engine.assessment import hardware_assessment
from windows_intelligence.process_intelligence.process_inventory import ProcessInventory
from windows_intelligence.process_intelligence.task_manager import TaskManagerInspector as Tasks
from windows_intelligence.system_introspection import platform_evidence as pe
from windows_intelligence.system_introspection.driver_inspector import KernelDriverInspector as Drivers


def rsmb(data):
    return struct.pack("<4BI", 0, 3, 1, 0, len(data)) + data


@pytest.mark.parametrize("data", [b"", b"\1\3\0\0\0\0", b"\1\4\0\0A\0", b"\1\xff\0\0\0\0"])
def test_bad_smbios(data):
    with pytest.raises(ValueError):
        pe.parse_smbios(rsmb(data))


def test_selected_fields_only():
    raw = rsmb(b"\1\10\0\0\1\2\0\3Vendor\0Model\0PRIVATE\0\0\x7f\4\0\0\0\0")
    result = pe.parse_smbios(raw)
    assert result["structures"] == 2 and result["end_marker"]
    assert result["fields"] == {"SystemManufacturer": "Vendor", "SystemProductName": "Model"}
    assert "PRIVATE" not in str(result)


@pytest.mark.parametrize("bad", [True, False])
def test_acpi_duplicate_coverage(bad):
    data = bytearray(b"SSDT" + struct.pack("<I", 36) + bytes(28))
    data[9] = (-sum(data) + int(bad)) % 256
    with patch.object(pe, "_table", side_effect=[b"SSDTSSDTMSDM", data]) as read:
        result = pe._acpi(None)
    assert read.call_count == 2
    assert result["instances"] == 3 and result["status"] == "partial"
    assert result["valid_checksums"] == int(not bad)
    assert result["invalid_checksums"] == int(bad)
    assert result["checked_instances"] == 1
    assert result["unchecked"] == dict(inventory_only=1, duplicate_instances=1, unavailable=0)
    assert result["tables"][0]["scope"] == "first_instance"
    assert result["tables"][1]["validation"] == "inventory_only"


def test_boot_partial():
    def mode(out):
        out._obj.value = 2
        return True

    with patch.object(pe, "_layout", side_effect=PermissionError()), patch.object(pe, "_registry", return_value=0):
        result = pe._boot(SimpleNamespace(GetFirmwareType=mode))
    assert result["status"] == "partial" and result["mode"] == "UEFI"
    assert result["secure_boot_registry"] is False and result["windows_volume"] is None


def test_multiple_extents(monkeypatch):
    monkeypatch.setenv("SystemDrive", "C:")
    with patch.object(pe, "_ioctl", return_value=struct.pack("<I", 2) + bytes(52)) as query:
        with pytest.raises(ValueError, match="ambiguous"):
            pe._layout(None)
    assert query.call_count == 1


def test_firmware_origin():
    raw = {"firmware": {"status": "partial", "registry_comparison": {
        "BIOSVersion": "mismatch", "BIOSVendor": "match"}}}
    claims = hardware_assessment(raw)["claims"]
    assert claims["firmware_BIOSVersion"]["basis"] == "conflicting_observations"
    assert claims["firmware_BIOSVendor"]["complete_origins"] == 1
    assert not claims["firmware_BIOSVendor"]["independent_corroboration"]


def test_psapi_unavailable():
    with patch.object(Drivers, "_get_psapi_library", return_value=None), patch.object(os, "name", "nt"):
        for flt in ("dxg", None):
            result = Drivers.audit_drivers(driver_name_filter=flt)
            assert result["status"] == "unavailable"
            assert "total_drivers_loaded" not in result


def test_psapi_redacted():
    def enum(bases, size, used):
        used._obj.value = pe.c.sizeof(pe.c.c_void_p)
        return True

    api = SimpleNamespace(EnumDeviceDrivers=enum)
    with patch.object(Drivers, "_get_psapi_library", return_value=api):
        assert Drivers._inventory() == ([], "restricted_inventory", 1)


def test_page_filter():
    rows = [dict(driver_name=k, file_path="", file_exists=False, kernel_base_int=42)
            for k in ("z.sys", "a.sys", "b.dll")]
    with patch.object(Drivers, "_inventory", return_value=(rows, None, 3)), patch.object(os, "name", "nt"):
        page = Drivers.audit_drivers(limit=1, driver_name_filter="SYS")
        assert page["next_offset"] == 1 and page["matched_count"] == 2
        assert page["drivers"][0]["driver_name"] == "a.sys"
        assert "kernel_base_int" not in page["drivers"][0]
        assert Drivers.audit_drivers(offset=1, limit=1, driver_name_filter="sys")["next_offset"] is None
        for limit in (True, 257, 0):
            with pytest.raises(ValueError):
                Drivers.audit_drivers(limit=limit)


@pytest.mark.parametrize("reverse", [True, False])
def test_denied_is_not_zero(reverse):
    api = Mock()
    api.OpenProcess.side_effect = [0, 1]
    api.GetLastError.return_value = 5
    rows = [{"process_id": pid} for pid in (4, 20, 21)]
    with patch.object(Tasks, "_get_k32", return_value=api), patch.object(Tasks, "_get_psapi", return_value=Mock()), \
            patch.object(Tasks, "_get_architecture", return_value="x64"), \
            patch.object(ProcessInventory, "enumerate_processes", return_value=rows), patch.object(os, "name", "nt"):
        result = Tasks.list_processes(reverse=reverse)
    assert result["processes"][0]["working_set_mb"] == 0
    assert rows[1]["working_set_mb"] is None and rows[1]["handle_count"] is None
    assert rows[1]["telemetry_status"] == "access_denied"
    assert rows[0]["telemetry_status"] == "skipped_system"
    assert report("bintra_process_resource_audit", result)["coverage"] == "partial"


def test_inventory_resize_and_failed_lookup():
    width = pe.c.sizeof(pe.c.c_void_p)

    def enum(bases, capacity, used):
        if capacity == 512 * width:
            used._obj.value = width * 513
        else:
            used._obj.value = width * 2
            bases[0], bases[1] = 1, 2
        return True

    def lookup(base, buf, size):
        if base == 2:
            return 0
        buf.value = "first.sys"
        return len(buf.value)

    api = SimpleNamespace(EnumDeviceDrivers=enum, GetDeviceDriverBaseNameW=lookup,
                          GetDeviceDriverFileNameW=lookup)
    with patch.object(Drivers, "_get_psapi_library", return_value=api):
        rows, issue, count = Drivers._inventory()
    assert count == 2 and issue == "incomplete_driver_metadata"
    assert rows[1]["driver_name"] == rows[1]["file_path"] == ""
    assert rows[1]["file_size"] is None and rows[1]["file_exists"] is None


def test_opt_in_collection():
    from windows_intelligence.system_introspection.native_evidence import enrich_hardware
    with patch.object(pe, "collect", return_value={"status": "unavailable"}) as read, patch.object(os, "name", "nt"):
        assert enrich_hardware({"status": "success"}) == {"status": "success"}
        read.assert_not_called()
        result = enrich_hardware({"status": "success"}, boot=True, assess_evidence=True)
        read.assert_called_once_with("boot")
    assert result["status"] == "partial"
    assert "boot_incomplete" in result["assessment"]["gaps"]


def test_acpi_errors_preserve_other_instances():
    data = bytearray(b"DMAR" + struct.pack("<I", 36) + bytes(28))
    data[9] = -sum(data) % 256
    with patch.object(pe, "_table", side_effect=[
            b"DMARDBG2DBG2FIDTSLICMSDM", data, PermissionError(), b"bad"]) as read:
        result = pe._acpi(None)
    assert read.call_count == 4
    assert result["valid_checksums"] == 1 and result["invalid_checksums"] == 0
    assert result["unchecked"] == dict(inventory_only=2, duplicate_instances=1, unavailable=2)
    assert sum(result["unchecked"].values()) + result["checked_instances"] == result["instances"]
    assert "acpi_checksum_failure" not in hardware_assessment({"acpi": result})["gaps"]


@pytest.mark.parametrize("state", [True, False])
def test_kernel_registry_assessment(state):
    boot = dict(mode="UEFI", secure_boot_registry=state)
    issues = {}
    kernel = dict(enabled=False, capable=True, status="success")
    with patch.object(pe, "_kernel_secure_boot", return_value=kernel), patch.object(
            pe, "_boot_signatures", return_value={"files": {"loader": {"validation": "trusted"}}}):
        pe._boot_checks(None, boot, issues)
    assessment = hardware_assessment({"boot": boot})
    claim = assessment["claims"]["secure_boot_enabled"]
    assert not claim["independent_corroboration"]
    assert ("secure_boot_state_conflict" in assessment["gaps"]) == state
    assert ("secure_boot_disabled" in assessment["gaps"]) != state
    assert ("secure_boot_kernel" in issues) == state
    assert boot["boot_chain_attested"] is None
    assert "active_efi_image_unverified" in assessment["gaps"]


def test_unavailable_kernel_and_untrusted_file():
    boot = dict(mode="UEFI", secure_boot_registry=False)
    issues = {}
    with patch.object(pe, "_kernel_secure_boot", return_value=dict(status="unavailable")), patch.object(
            pe, "_boot_signatures", return_value={"files": {"loader": {"validation": "not_verified"}}}):
        pe._boot_checks(None, boot, issues)
    assert set(issues) == {"secure_boot_kernel", "boot_signatures"}
    assert "secure_boot_disabled" not in hardware_assessment({"boot": boot})["gaps"]


def test_firmware_mode_legacy_skips_efi():
    boot = dict(mode="BIOS", secure_boot_registry=None)
    issues = {}
    with patch.object(pe, "_kernel_secure_boot", side_effect=OSError()), patch.object(pe, "_boot_signatures") as read:
        pe._boot_checks(None, boot, issues)
    read.assert_not_called()
    assert "secure_boot_kernel" in issues


def test_gpt_partition_type_not_unique_id(monkeypatch):
    monkeypatch.setenv("SystemDrive", "C:")
    extents = struct.pack("<III", 1, 0, 3) + bytes(20)
    layout = bytearray(struct.pack("<II", 1, 2) + bytes(40 + 2 * 144))
    layout[80:96] = pe.ESP_TYPE
    layout[240:256] = pe.ESP_TYPE
    with patch.object(pe, "_ioctl", side_effect=[extents, layout]):
        result = pe._layout(None)
    assert result["disk"] == 3
    assert result["efi_system_partitions"] == 1


def test_offline_embedded_only():
    from windows_intelligence.signature_intelligence import WindowsSignatureIntelligence

    def windows_path(buf, size):
        buf.value = r"C:\Windows"
        return len(buf.value)

    api = SimpleNamespace(GetSystemWindowsDirectoryW=windows_path)
    with patch.object(os.path, "isfile", return_value=True), patch.object(
            WindowsSignatureIntelligence, "_verify_win32_signature",
            side_effect=[PermissionError(), dict(is_verified=True, win32_status_code="0x0")]) as verify:
        result = pe._boot_signatures(api)
    assert [r["validation"] for r in result["files"].values()] == ["unavailable", "trusted"]
    assert not result["revocation_checked"]
    assert verify.call_count == 2
    for call in verify.call_args_list:
        assert call.kwargs == dict(check_catalog=False, verify_revocation=False)


@pytest.mark.parametrize("status, flags, length", [
    (0, (0, 1), 2), (0, (1, 1), 2), (0, (2, 0), 2), (0, (0, 0), 1), (-1073741790, (0, 0), 0)])
def test_kernel_flag_contract(status, flags, length):
    def query(kind, output, size, used):
        assert kind == 0x91 and size == 2
        output[:] = flags
        used._obj.value = length
        return status

    api = SimpleNamespace(NtQuerySystemInformation=query)
    with patch.object(pe.c, "WinDLL", create=True, return_value=api):
        if status:
            assert pe._kernel_secure_boot() == dict(status="unavailable", ntstatus="0xc0000022")
        elif length != 2 or flags[0] == 2:
            with pytest.raises(ValueError, match="invalid_secure_boot_flags"):
                pe._kernel_secure_boot()
        else:
            assert pe._kernel_secure_boot() == dict(status="success", enabled=bool(flags[0]), capable=True)
