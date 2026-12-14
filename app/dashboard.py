"""Read-only overview of one recorded scan's service evidence."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import math


ML_LEVELS = ("high", "medium", "unavailable", "low")


UNKNOWN_IDENTITIES = {"", "unknown", "unknown vendor", "unknown device type",
                      "locally administered"}


def service_identity_hint(device: dict) -> str:
    """Describe an observed service pattern without asserting device identity."""
    services = {str(service.get("service_name") or "").lower()
                for service in device.get("services", [])}

    if services & {"mqtt", "mqtts"}:
        return "MQTT service host"
    elif services & {"rtsp"}:
        return "Media service host"
    elif services & {"modbus"}:
        return "Modbus service host"
    elif services & {"http", "https", "ssl/http"}:
        return "Web service host"
    elif services & {"ssh"}:
        return "Remote-access service host"
    elif services & {"snmp"}:
        return "SNMP service host"
    elif services & {"telnet", "ftp"}:
        return "Telnet or FTP service host"
    elif services:
        return "Service observed; device type unknown"
    return "No service-based hint"


def describe_device_identity(device: dict) -> dict[str, str]:
    vendor = (device.get("vendor") or "").strip()
    vendor_known = vendor.lower() not in UNKNOWN_IDENTITIES and not vendor.lower().startswith("unknown")
    device_type = (device.get("device_type") or "").strip()
    type_known = device_type.lower() not in UNKNOWN_IDENTITIES and not device_type.lower().startswith("unknown")
    raw_confidence = device.get("identity_confidence")
    confidence = (float(raw_confidence) if isinstance(raw_confidence, (int, float))
                  and not isinstance(raw_confidence, bool)
                  and math.isfinite(raw_confidence) and 0 <= raw_confidence <= 1 else None)
    if raw_confidence is None:
        confidence_text = "Not measured"
    elif confidence is None:
        confidence_text = "Invalid recorded score"
    else:
        confidence_text = f"{confidence:.2f} (recorded score; not calibrated)"

    if confidence is not None and confidence < 0.5:
        identity = "Unknown device"
        note = "Recorded identification score is low; the reported type is not treated as identified."
    elif not type_known:
        identity = "Unknown device"
        note = "The scan did not establish a device type. Service patterns are shown only as hints."
    elif confidence is None:
        identity = device_type
        note = "A device type was reported, but no usable identification score was recorded."
    else:
        identity = device_type
        note = "The recorded score describes the source's identification confidence, not verified asset identity."

    return {
        "display_mac": (device.get("mac_address") or "Not recorded"),
        "display_vendor": vendor if vendor_known else "Unknown vendor",
        "display_device_type": identity,
        "service_identity_hint": service_identity_hint(device),
        "identity_confidence_text": confidence_text,
        "identity_uncertainty_note": note,
    }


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


def load_devices(connection, scan_id: int) -> list[dict]:
    rows = connection.execute(
        """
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
        SELECT d.device_id, d.ip_address, d.mac_address, d.vendor, d.device_type,
               d.identity_confidence,
               COALESCE(s.service_count, 0) AS service_count,
               s.service_summary
        FROM device_observation AS d
        LEFT JOIN services AS s ON s.device_id = d.device_id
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
        device.update(describe_device_identity(device))
    return devices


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


