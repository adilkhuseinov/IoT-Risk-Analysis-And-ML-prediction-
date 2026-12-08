import csv
from datetime import datetime, timedelta, timezone

from app.recon_window_features import extract_windows


def write_flows(path, flows):
    with path.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=(
            "uid", "start_time_utc", "src_ip", "dst_ip", "dst_port", "conn_state",
        ))
        writer.writeheader()
        writer.writerows(flows)


def flow(uid, when, target, port, state, source="172.28.0.1"):
    return {
        "uid": uid,
        "start_time_utc": when.isoformat(),
        "src_ip": source,
        "dst_ip": target,
        "dst_port": port,
        "conn_state": state,
    }


def test_aligned_windows_keep_benign_and_multi_port_scan_separate(tmp_path):
    path = tmp_path / "flows.csv"
    start = datetime(2026, 12, 8, 12, 0, 59, tzinfo=timezone.utc)
    flows = [
        flow(f"web-{i}", start, f"172.28.0.{80+i}", 443, "SF")
        for i in range(5)
    ]
    flows += [
        flow(f"scan-{port}", start + timedelta(seconds=2), "172.28.0.90", port, "REJ")
        for port in (21, 22, 23, 80)
    ]
    write_flows(path, flows)

    windows = extract_windows(path, source_ip="172.28.0.1", target_network="172.28.0.0/24")

    assert [window["scan_like_pattern"] for window in windows] == ["none", "multi_port_target"]
    assert [window["flow_count"] for window in windows] == [5, 4]


def test_multi_target_scan_requires_failed_connections(tmp_path):
    path = tmp_path / "flows.csv"
    start = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
    flows = [
        flow(f"closed-{i}", start, f"172.28.0.{80+i}", 80, "REJ")
        for i in range(8)
    ]
    flows += [
        flow(f"web-{i}", start, f"172.28.0.{100+i}", 443, "SF", source="172.28.0.2")
        for i in range(8)
    ]
    write_flows(path, flows)

    windows = extract_windows(path, target_network="172.28.0.0/24")

    assert [window["scan_like_pattern"] for window in windows] == ["multi_target_port", "none"]
    assert windows[0]["max_targets_per_port"] == 8
    assert windows[1]["failed_fraction"] == 0
