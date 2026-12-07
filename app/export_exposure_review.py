import argparse
import csv
import sqlite3
from pathlib import Path

from app.features import extract_features


PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATABASE_PATH = PROJECT_ROOT / "data" / "iot_risk.db"
FEATURE_COLUMNS = (
    "identity_confidence",
    "open_port_count",
    "service_count",
    "has_telnet",
    "has_ftp",
    "has_http",
    "has_https",
    "has_mqtt",
    "has_mqtts",
    "has_remote_admin",
    "insecure_service_count",
    "unknown_service_count",
)
FIELDNAMES = (
    "observation_id",
    "scan_id",
    "source_type",
    "scan_date",
    "target_range",
    "ip_address",
    "mac_address",
    "vendor",
    "device_type",
    "observed_services",
    *FEATURE_COLUMNS,
    "risk_level",
    "label_reason",
    "label_date",
    "reviewer",
)


def review_rows(connection: sqlite3.Connection, scan_id: int, source_type: str) -> list[dict]:
    connection.row_factory = sqlite3.Row
    scan = connection.execute(
        "SELECT scan_id, target_range, completed_at FROM scan WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()
    if scan is None:
        raise ValueError(f"Scan {scan_id} does not exist.")

    devices = connection.execute(
        """SELECT device_id, ip_address, mac_address, vendor, device_type,
                  identity_confidence
           FROM device_observation WHERE scan_id = ? ORDER BY device_id""",
        (scan_id,),
    ).fetchall()
    if not devices:
        raise ValueError(f"Scan {scan_id} has no device observations.")

    rows = []
    for device in devices:
        services = [
            dict(service)
            for service in connection.execute(
                """SELECT port, protocol, service_name, product, version, extra_info
                   FROM service_observation WHERE device_id = ?
                   ORDER BY port, protocol""",
                (device["device_id"],),
            )
        ]
        features = extract_features({**dict(device), "services": services})
        observed_services = "; ".join(
            " ".join(
                str(part)
                for part in (
                    f"{service['port']}/{service['protocol']}",
                    service["service_name"] or "unidentified",
                    service["product"],
                    service["version"],
                    f"({service['extra_info']})" if service["extra_info"] else None,
                )
                if part
            )
            for service in services
        )
        rows.append(
            {
                "observation_id": f"scan-{scan_id}-device-{device['device_id']}",
                "scan_id": scan_id,
                "source_type": source_type,
                "scan_date": scan["completed_at"] or "",
                "target_range": scan["target_range"],
                "ip_address": device["ip_address"],
                "mac_address": device["mac_address"] or "",
                "vendor": device["vendor"] or "",
                "device_type": device["device_type"] or "",
                "observed_services": observed_services,
                **{name: features[name] for name in FEATURE_COLUMNS},
                "risk_level": "",
                "label_reason": "",
                "label_date": "",
                "reviewer": "",
            }
        )
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan-id", type=int, required=True)
    parser.add_argument("--source-type", choices=("simulated", "authorised-real"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    with sqlite3.connect(f"file:{DATABASE_PATH}?mode=ro", uri=True) as connection:
        rows = review_rows(connection, args.scan_id, args.source_type)

    with args.output.open("x", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
    print(f"Exported {len(rows)} observations for review to {args.output}")


if __name__ == "__main__":
    main()
