"""Aggregate Zeek connection rows into source/time windows for lab recon checks.

The indicators describe connection patterns, not malicious intent or the risk
of a target device. Thresholds are provisional and fixed before validation.
"""

import csv
import ipaddress
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


WINDOW_SECONDS = 60
MIN_FAILED_FRACTION = 0.5
MIN_PORTS_PER_TARGET = 3
MIN_TARGETS_PER_PORT = 8
FAILED_STATES = {"REJ", "S0"}
REQUIRED = {"uid", "start_time_utc", "src_ip", "dst_ip", "dst_port", "conn_state"}


def _timestamp(value: str, path: Path, row_number: int) -> float:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError(f"{path}:{row_number}: invalid start_time_utc") from error
    if parsed.tzinfo is None:
        raise ValueError(f"{path}:{row_number}: start_time_utc lacks timezone")
    return parsed.timestamp()


def extract_windows(
    path: Path,
    *,
    source_ip: str | None = None,
    target_network: str | None = None,
) -> list[dict]:
    """Return one record per source and aligned UTC minute."""
    network = ipaddress.ip_network(target_network) if target_network else None
    groups = defaultdict(lambda: {
        "ports_by_target": defaultdict(set),
        "targets_by_port": defaultdict(set),
        "states": Counter(),
        "flow_count": 0,
        "first_ts": float("inf"),
        "last_ts": float("-inf"),
    })
    seen_uids = set()
    with path.open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        if not reader.fieldnames or REQUIRED - set(reader.fieldnames):
            raise ValueError(f"{path}: missing required Zeek columns")
        for row_number, row in enumerate(reader, 2):
            if not row["uid"] or not row["src_ip"] or not row["dst_ip"]:
                raise ValueError(f"{path}:{row_number}: missing connection identity")
            if row["uid"] in seen_uids:
                raise ValueError(f"{path}:{row_number}: duplicate Zeek UID")
            seen_uids.add(row["uid"])
            if source_ip is not None and row["src_ip"] != source_ip:
                continue
            if network is not None:
                try:
                    target_address = ipaddress.ip_address(row["dst_ip"])
                except ValueError as error:
                    raise ValueError(f"{path}:{row_number}: invalid dst_ip") from error
                if target_address not in network:
                    continue
            timestamp = _timestamp(row["start_time_utc"], path, row_number)
            try:
                port = int(row["dst_port"])
            except ValueError as error:
                raise ValueError(f"{path}:{row_number}: invalid dst_port") from error
            if not 1 <= port <= 65535:
                raise ValueError(f"{path}:{row_number}: dst_port out of range")
            bucket = int(timestamp // WINDOW_SECONDS) * WINDOW_SECONDS
            group = groups[(row["src_ip"], bucket)]
            group["ports_by_target"][row["dst_ip"]].add(port)
            group["targets_by_port"][port].add(row["dst_ip"])
            group["states"][row["conn_state"] or "unknown"] += 1
            group["flow_count"] += 1
            group["first_ts"] = min(group["first_ts"], timestamp)
            group["last_ts"] = max(group["last_ts"], timestamp)

    windows = []
    for (origin, bucket), group in sorted(groups.items()):
        targets = group["ports_by_target"]
        ports = group["targets_by_port"]
        max_ports = max(map(len, targets.values()))
        max_targets = max(map(len, ports.values()))
        failed = sum(group["states"][state] for state in FAILED_STATES)
        failed_fraction = failed / group["flow_count"]
        vertical = (
            max_ports >= MIN_PORTS_PER_TARGET
            and failed_fraction >= MIN_FAILED_FRACTION
        )
        horizontal = (
            max_targets >= MIN_TARGETS_PER_PORT
            and failed_fraction >= MIN_FAILED_FRACTION
        )
        if vertical and horizontal:
            pattern = "both"
        elif vertical:
            pattern = "multi_port_target"
        elif horizontal:
            pattern = "multi_target_port"
        else:
            pattern = "none"
        windows.append({
            "source_ip": origin,
            "window_start_utc": datetime.fromtimestamp(bucket, timezone.utc).isoformat(),
            "window_seconds": WINDOW_SECONDS,
            "first_flow_utc": datetime.fromtimestamp(group["first_ts"], timezone.utc).isoformat(),
            "last_flow_utc": datetime.fromtimestamp(group["last_ts"], timezone.utc).isoformat(),
            "flow_count": group["flow_count"],
            "distinct_targets": len(targets),
            "distinct_ports": len(ports),
            "max_ports_per_target": max_ports,
            "max_targets_per_port": max_targets,
            "failed_fraction": failed_fraction,
            "connection_states": dict(sorted(group["states"].items())),
            "scan_like_pattern": pattern,
        })
    return windows
