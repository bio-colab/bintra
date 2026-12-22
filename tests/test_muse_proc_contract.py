"""Synthetic Linux counters and socket tables, runnable on every CI host."""
from io import StringIO
from unittest.mock import patch

import pytest

from windows_intelligence.process_intelligence.task_manager import TaskManagerInspector as Manager, ProcessInventory
from windows_intelligence.system_introspection.network_inspector import NetworkHardwareInspector as Network


def perf(*stats, uptime="3600 12", memory="MemTotal: 2048 kB\nMemAvailable: 512 kB"):
    samples = iter(stats)

    def read(path, **kwargs):
        if path == "/proc/stat":
            return StringIO(next(samples))
        if path == "/proc/uptime":
            return StringIO(uptime)
        return StringIO(memory)

    with patch("builtins.open", read), patch.object(ProcessInventory, "enumerate_processes", return_value=[]), patch("time.sleep"):
        return Manager._system_performance_linux(0.05)


def test_guest_ticks_already_in_user_and_nice():
    result = perf("cpu 100 0 0 100 0 0 0 0 50 0", "cpu 120 0 0 120 0 0 0 0 70 0")
    assert result["cpu_utilization_percent"] == 50.0


@pytest.mark.parametrize("sample", ["", "cpu 1", "cpu ? 0 0 0", "cpu 1 0 0 1"])
def test_no_sample_does_not_invent_idle_or_boot_time(sample):
    result = perf(sample, sample, uptime="")
    assert result["cpu_utilization_percent"] is None
    assert result["uptime"]["boot_time_utc"] is None
    assert result["uptime"]["uptime_seconds"] is None


def test_missing_total_is_not_success():
    assert perf("", "", memory="MemFree: 10 kB")["status"] == "error"


def sockets(text, pid=None):
    def read(path, **kwargs):
        if path != "/proc/net/unix":
            raise PermissionError
        return StringIO("header\n" + text)

    with patch("builtins.open", read), patch("os.listdir", return_value=["33"]), patch("os.readlink", return_value="socket:[41]"):
        return Network._audit_tcp_connections_linux(pid)


def test_filtered_socket_counts_and_spaces():
    rows = "0: 2 0 10000 1 01 41 /tmp/my socket\n1: 2 0 10000 1 01 42 /other\n"
    result = sockets(rows, 33)
    assert result["unix_sockets"][0]["path"] == "/tmp/my socket"
    assert result["unix_named_count"] == result["unix_socket_count"] == result["unix_listening_count"] == 1
    assert not result["unix_sockets_truncated"]
    assert result["inaccessible_process_count"] == 0
    assert len(result["unavailable_tables"]) == 4


def test_invalid_unix_type():
    assert not sockets("0: 2 0 0 xyz 01 41 /tmp/s\n")["unix_sockets"]


def test_table_cap_reported():
    result = sockets("0: 2 0 0 1 01 41\n" * 16385)
    assert result["unix_socket_count"] == 16384
    assert result["unix_sockets_truncated"]


def test_unknown_pin_never_uses_branch_head(monkeypatch, tmp_path):
    import subprocess
    import sys
    from bintra_cli.commands import maintenance as updater

    (tmp_path / ".git").mkdir()
    monkeypatch.setattr(updater, "REPO_ROOT", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["bintra", "update", "--ref", "absent", "--yes"])
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        if any(arg.startswith("absent") for arg in cmd):
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="origin" if cmd[1] == "remote" else "abc")

    monkeypatch.setattr(updater, "_run_subprocess", run)
    with pytest.raises(SystemExit) as error:
        updater._handle_update()
    assert error.value.code == 1
    assert not any("FETCH_HEAD" in " ".join(cmd) or cmd[1] in ("merge", "pull", "-m") for cmd in calls)


def test_installed_update_honors_branch(monkeypatch, tmp_path):
    import sys
    from bintra_cli.commands import maintenance as updater

    monkeypatch.setattr(updater, "REPO_ROOT", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["bintra", "update", "--branch", "bintra-muse", "--yes"])
    with patch.object(updater, "_run_subprocess") as run:
        updater._handle_update()
    assert run.call_args.args[0][-1].endswith("@bintra-muse")


def test_pid_tcp_parser_is_scoped_and_decodes_ipv6():
    import socket
    import struct
    from unittest.mock import Mock

    loopback = socket.inet_pton(socket.AF_INET6, "::1")
    addr = "".join(f"{word:08X}" for word in struct.unpack("=IIII", loopback))
    files = {"/proc/net/tcp": "header\n", "/proc/net/tcp6": f"header\n0: {addr}:01BB {addr}:0000 0A 0 0 0 0 0 41\n"}
    folders = Mock(return_value=["5"])
    with patch("builtins.open", lambda path, **kw: StringIO(files[path])), patch("os.listdir", folders), patch("os.readlink", return_value="socket:[41]"):
        result = Network._audit_tcp_connections_linux(33, tcp_only=True)
    folders.assert_called_once_with("/proc/33/fd")
    assert result["connections"][0]["local_address"] == "[::1]:443"
    assert result["connections"][0]["pid"] == 33


def test_storage_cap_prioritizes_disks_and_distinguishes_unknown():
    import os
    from windows_intelligence.system_introspection.device_inspector import NativeDeviceInspector

    def read(path, **kwargs):
        if path == "/proc/mounts":
            return StringIO("")
        if os.path.basename(path) != "size":
            raise FileNotFoundError
        name = os.path.basename(os.path.dirname(path))
        return StringIO({"sda": "4096", "sdb": "bad"}.get(name, "0"))

    nodes = [f"loop{i}" for i in range(20)] + ["sdb", "sda"]
    with patch("builtins.open", read), patch("os.listdir", return_value=nodes):
        result = NativeDeviceInspector._audit_storage_linux(2)
    disks = result["physical_drives"]
    assert len(disks) == 2
    assert disks[0]["device_name"] == "/dev/sda" and disks[0]["total_bytes"] == 4096 * 512
    assert disks[1]["total_bytes"] is None
    assert result["summary"]["drives_truncated"] is True
