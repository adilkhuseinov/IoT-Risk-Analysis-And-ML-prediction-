"""Convert Zeek JSON logs into the ToN_IoT behaviour model's input schema.

This first adapter accepts at most one HTTP, SSL, or DNS event per connection
UID. It rejects ambiguous multi-transaction connections instead of silently
choosing an event. Missing protocol-specific fields use the same 0 / '-'
defaults as the ToN_IoT training script.
"""

import argparse
import csv
import json
import ipaddress
import math
from datetime import datetime, timezone
from pathlib import Path

from app.attack_analysis import FEATURES


CONN_NUMERIC = {
    "src_port": "id.orig_p",
    "dst_port": "id.resp_p",
    "duration": "duration",
    "src_bytes": "orig_bytes",
    "dst_bytes": "resp_bytes",
    "missed_bytes": "missed_bytes",
    "src_pkts": "orig_pkts",
    "src_ip_bytes": "orig_ip_bytes",
    "dst_pkts": "resp_pkts",
    "dst_ip_bytes": "resp_ip_bytes",
}
DNS_NUMERIC = {
    "dns_qclass": "qclass",
    "dns_qtype": "qtype",
    "dns_rcode": "rcode",
}
HTTP_NUMERIC = {
    "http_request_body_len": "request_body_len",
    "http_response_body_len": "response_body_len",
    "http_status_code": "status_code",
}
CONN_CATEGORICAL = {
    "proto": "proto",
    "service": "service",
    "conn_state": "conn_state",
}
SSL_CATEGORICAL = {"ssl_version": "version"}
HTTP_CATEGORICAL = {
    "http_method": "method",
    "http_version": "version",
}


def read_log(path: Path, *, required: bool = False) -> list[dict]:
    if not path.exists():
        if required:
            raise FileNotFoundError(path)
        return []
    records = []
    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if line.strip():
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as error:
                    raise ValueError(f"{path}:{line_number}: invalid Zeek JSON") from error
                if (not isinstance(record, dict) or not isinstance(record.get("uid"), str)
                        or not record["uid"]):
                    raise ValueError(f"{path}:{line_number}: missing Zeek uid")
                records.append(record)
    return records


def index_unique(records: list[dict], log_name: str) -> dict[str, dict]:
    indexed = {}
    for record in records:
        uid = record["uid"]
        if uid in indexed:
            raise ValueError(f"{log_name}: multiple records for uid {uid}")
        indexed[uid] = record
    return indexed


def numeric(record: dict, key: str) -> int | float:
    value = record.get(key)
    if value is None or value == "-":
        return 0
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or not math.isfinite(value) or value < 0):
        raise ValueError(f"Expected numeric Zeek field {key}: {value!r}")
    return value


def category(record: dict, key: str) -> str:
    value = record.get(key)
    if value is None or value == "":
        return "-"
    if not isinstance(value, str):
        raise ValueError(f"Expected text Zeek field {key}: {value!r}")
    return value


def add_fields(output: dict, record: dict, mapping: dict, converter) -> None:
    for target, source in mapping.items():
        output[target] = converter(record, source)


def convert(log_dir: Path) -> list[dict]:
    connections = read_log(log_dir / "conn.log", required=True)
    if not connections:
        raise ValueError("conn.log has no connections")
    conn_by_uid = index_unique(connections, "conn.log")
    side_logs = {
        name: index_unique(read_log(log_dir / f"{name}.log"), f"{name}.log")
        for name in ("dns", "http", "ssl")
    }
    for name, indexed in side_logs.items():
        orphan_uids = set(indexed) - set(conn_by_uid)
        if orphan_uids:
            raise ValueError(f"{name}.log has uids absent from conn.log")

    rows = []
    for connection in connections:
        uid = connection["uid"]
        start_timestamp = connection.get("ts")
        if (isinstance(start_timestamp, bool) or not isinstance(start_timestamp, (int, float))
                or not math.isfinite(start_timestamp) or start_timestamp < 0):
            raise ValueError(f"conn.log uid {uid} lacks a numeric ts")
        for key in ("id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p"):
            if key not in connection:
                raise ValueError(f"conn.log uid {uid} lacks {key}")
        for key in ("id.orig_h", "id.resp_h"):
            try:
                ipaddress.ip_address(connection[key])
            except ValueError as error:
                raise ValueError(f"conn.log uid {uid} has invalid {key}") from error
        for key in ("id.orig_p", "id.resp_p"):
            port = numeric(connection, key)
            if not isinstance(port, int) or not 0 < port <= 65535:
                raise ValueError(f"conn.log uid {uid} has invalid {key}")
        dns = side_logs["dns"].get(uid, {})
        http = side_logs["http"].get(uid, {})
        ssl = side_logs["ssl"].get(uid, {})

        row = {
            "uid": uid,
            "start_time_utc": datetime.fromtimestamp(
                start_timestamp, timezone.utc,
            ).isoformat(),
            "src_ip": connection["id.orig_h"],
            "dst_ip": connection["id.resp_h"],
        }
        add_fields(row, connection, CONN_NUMERIC, numeric)
        add_fields(row, dns, DNS_NUMERIC, numeric)
        add_fields(row, http, HTTP_NUMERIC, numeric)
        add_fields(row, connection, CONN_CATEGORICAL, category)
        add_fields(row, ssl, SSL_CATEGORICAL, category)
        add_fields(row, http, HTTP_CATEGORICAL, category)
        if set(FEATURES) != set(row) - {
            "uid", "start_time_utc", "src_ip", "dst_ip",
        }:
            raise ValueError("Converted fields do not match the ToN_IoT model schema")
        rows.append(row)
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = convert(args.log_dir)
    with args.output.open("x", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(
            output,
            fieldnames=["uid", "start_time_utc", "src_ip", "dst_ip", *FEATURES],
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)
    print(f"Converted {len(rows)} Zeek connections to {args.output}")


if __name__ == "__main__":
    main()
