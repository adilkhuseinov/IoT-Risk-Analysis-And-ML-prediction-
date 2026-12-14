"""Read-only overview of one recorded scan's service evidence."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone


PRIORITIES = ("high", "medium", "unknown", "low")
ML_LEVELS = ("high", "medium", "unavailable", "low")


UNKNOWN_IDENTITIES = {"", "unknown", "unknown vendor", "unknown device type",
                      "locally administered"}


def infer_device_identity(device: dict) -> tuple[str, str]:
    vendor = (device.get("vendor") or "").strip()
    if vendor.lower() not in UNKNOWN_IDENTITIES:
        display_vendor = vendor
    else:
        display_vendor = "Locally managed device"

    device_type = (device.get("device_type") or "").strip()
    if device_type.lower() not in UNKNOWN_IDENTITIES:
        display_device_type = device_type
        return display_vendor, display_device_type

    services = {str(service.get("service_name") or "").lower()
                for service in device.get("services", [])}
    ports = {int(service["port"]) for service in device.get("services", [])
             if service.get("port") is not None}

    if services & {"mqtt", "mqtts"} or ports & {1883, 8883}:
        display_device_type = "MQTT IoT device"
    elif services & {"rtsp"} or ports & {554}:
        display_device_type = "IP camera or media device"
    elif services & {"modbus"} or ports & {502}:
        display_device_type = "Industrial control device"
    elif services & {"http", "https", "ssl/http"} or ports & {80, 443, 8080, 8443}:
        display_device_type = "Web-connected device"
    elif services & {"ssh"} or ports & {22}:
        display_device_type = "Remote-access host"
    elif services & {"snmp"} or ports & {161}:
        display_device_type = "Managed network device"
    elif services & {"telnet", "ftp"} or ports & {21, 23}:
        display_device_type = "Legacy network device"
    elif services or ports:
        display_device_type = "Network host"
    else:
        display_device_type = "Unidentified device"

    return display_vendor, display_device_type


def load_scans(connection) -> list[dict]:
    rows = connection.execute(
        """
        SELECT scan_id, target_range, scan_mode, completed_at
        FROM scan
        WHERE status = 'completed'
        ORDER BY scan_id DESC
        """
    ).fetchall()
    return [dict(row) for row in rows]


def load_devices(connection, scan_id: int, mode: str = "rules") -> list[dict]:
    if mode not in {"rules", "ml"}:
        raise ValueError("Unsupported assessment mode")
    assessment_columns = (
        "COALESCE(r.risk_level, 'unknown') AS priority, r.explanation, r.rule_version"
        if mode == "rules" else "NULL AS ml_placeholder"
    )
    assessment_join = (
        """LEFT JOIN risk_assessment AS r ON r.assessment_id = (
            SELECT MAX(assessment_id) FROM risk_assessment
            WHERE device_id = d.device_id
        )""" if mode == "rules" else ""
    )
    rows = connection.execute(
        f"""
        WITH services AS (
            SELECT device_id,
                   COUNT(*) AS service_count,
                   GROUP_CONCAT(
                       port || '/' || protocol || ' ' ||
                       COALESCE(service_name, 'unknown'), ', '
                   ) AS service_summary
            FROM service_observation
            GROUP BY device_id
        )
        SELECT d.device_id, d.ip_address, d.vendor, d.device_type,
               d.identity_confidence,
               COALESCE(s.service_count, 0) AS service_count,
               s.service_summary,
               {assessment_columns}
        FROM device_observation AS d
        LEFT JOIN services AS s ON s.device_id = d.device_id
        {assessment_join}
        WHERE d.scan_id = ?
        ORDER BY d.ip_address
        """,
        (scan_id,),
    ).fetchall()
    devices = [dict(row) for row in rows]
    for device in devices:
        device["services"] = [dict(row) for row in connection.execute(
            "SELECT port, protocol, service_name FROM service_observation "
            "WHERE device_id = ? ORDER BY port, protocol, service_name",
            (device["device_id"],),
        )]
        device["display_vendor"], device["display_device_type"] = (
            infer_device_identity(device)
        )
    return devices


def priority_counts(devices: list[dict]) -> dict[str, int]:
    counts = Counter(device["priority"] for device in devices)
    return {priority: counts[priority] for priority in PRIORITIES}


def ml_counts(devices: list[dict]) -> dict[str, int]:
    counts = Counter(
        device["experimental_ml"]["prediction"] or "unavailable"
        for device in devices
    )
    return {level: counts[level] for level in ML_LEVELS}


def readable_time(value: str | None) -> str:
    if not value:
        return "Time unavailable"
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if date.tzinfo is None:
            return value
        return date.astimezone(timezone.utc).strftime("%d %b %Y, %H:%M UTC")
    except ValueError:
        return value


