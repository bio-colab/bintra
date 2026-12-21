from collections import Counter
import os
import struct
from unittest.mock import patch

import pytest

from windows_intelligence.process_intelligence import process_counters as counters
from windows_intelligence.process_intelligence import live_telemetry as live


def record():
    data = bytearray(272)
    struct.pack_into("<II", data, 0, 0, 3)
    struct.pack_into("<QQQ", data, 32, 10, 15, 20)
    struct.pack_into("<HH4xQ", data, 56, 16, 16, 1256)
    struct.pack_into("<QQII", data, 80, 30, 20, 42, 0)
    struct.pack_into("<Q32xQ", data, 144, 2**20, 2**21)
    struct.pack_into("<QQ", data, 232, 10, 20)
    data[256:] = "test.exe".encode("utf-16le")
    return data


def test_counters_and_fallback():
    snapshot = counters.parse_table(record(), 1000)
    assert snapshot[30]["cpu"] == 35 and snapshot[30]["threads"] == 3
    row = dict(process_id=30, parent_process_id=20, executable_name="test.exe",
               telemetry_status="access_denied", open_process_error=5)
    wrong = dict(row, parent_process_id=21)
    with patch.object(counters, "snapshot", return_value=snapshot):
        counters.fill_missing([row, wrong])
    assert row["working_set_mb"] == 1 and row["commit_mb"] == 2 and row["session_id"] == 0
    assert row["open_process_error"] == 5 and row["telemetry_status"] == "success"
    assert wrong["telemetry_status"] == "access_denied"


@pytest.mark.parametrize("offset,value", [(0, 8), (0, 400), (56, 13), (64, 0), (64, 100000)])
def test_reject_bad_table(offset, value):
    data = record()
    struct.pack_into("<I", data, offset, value)
    with pytest.raises(ValueError):
        counters.parse_table(data, 1000)


def sample():
    row = counters.parse_table(record(), 1000)[30]
    return dict(ticks=1, utc="start", machine=dict(total=20, idle=10), rows={30: row}, stable={30},
                endpoints=Counter({(30, "tcp", "local", "remote", "ESTABLISHED"): 1}), complete=True,
                regions={42: (10, 3, 1)}, interfaces={1: (9, 200, 300)}, disks={"disk": (100, 20)},
                issues=[], files={30})


def test_interval_and_file_network_links():
    a, b = sample(), sample()
    b.update(ticks=2, machine=dict(total=100, idle=30), regions={42: (10, 3, 2)})
    b["rows"][30]["cpu"] += 10**7
    b["rows"][30]["rss"] -= 10
    b["rows"][30]["write"] += 4
    with patch.object(os, "cpu_count", return_value=4):
        event, rows = live._interval(a, b, 30)
    assert event["system"]["cpu_pct"] == 75
    assert event["region_changes"]["changed"] == 1
    assert rows[0]["cpu_pct"] == 25 and rows[0]["working_set_delta"] == -10
    assert rows[0]["io_write_bytes"] == 4 and rows[0]["endpoint_states"]["ESTABLISHED"] == 1
    assert event["file_users"] == ["30:10"]


def test_reused_pid_never_inherits_cpu_or_connections():
    a, b = sample(), sample()
    b.update(ticks=2)
    b["rows"][30]["created"] = 50
    event, rows = live._interval(a, b, 30)
    assert rows[0]["cpu_pct"] is None and rows[0]["working_set_delta"] is None
    assert event["region_changes"] is None
    assert event["started"] == {"30:50": "test.exe"} and event["exited"] == {"30:10": "test.exe"}
    assert event["linked_added"][0]["identity"] == "30:50"
    assert event["linked_removed"][0]["identity"] == "30:10"


def test_parent_time_order():
    a, b = sample(), sample()
    b["rows"][20] = dict(b["rows"][30], pid=20, created=11, parent=0)
    assert live._process_delta(a, b, 1)[0]["parent_identity"] is None
    b["rows"][20]["created"] = 9
    assert live._process_delta(a, b, 1)[0]["parent_identity"] == "20:9"


def test_failed_baseline_and_counter_reset():
    a, b = sample(), sample()
    a.update(rows={}, machine=None, complete=False)
    b.update(ticks=2, disks={"disk": (0, 30)})
    event, rows = live._interval(a, b, None)
    assert event["system"]["cpu_pct"] is None and event["started"] is None
    assert event["disks"][0]["read_bytes"] is None and rows[0]["cpu_pct"] is None
    assert "linked_added" not in event


def test_pressure_requires_three_samples():
    observation = dict(system=dict(cpu_pct=96, ram_pct=30))
    assert not live._findings([observation] * 2, [])
    assert live._findings([observation] * 3, [])[0]["code"] == "sustained_cpu_pct"


@pytest.mark.parametrize("options", [dict(samples=True), dict(samples=1), dict(samples=21),
                                     dict(interval_ms=10), dict(interval_ms=5000, samples=10), dict(pid=0)])
def test_bounds(options):
    with pytest.raises(ValueError):
        live.performance(**options)


def test_unmodified_default():
    with patch.object(live.TaskManagerInspector, "get_system_performance", return_value={"status": "success"}):
        assert live.performance() == {"status": "success"}
