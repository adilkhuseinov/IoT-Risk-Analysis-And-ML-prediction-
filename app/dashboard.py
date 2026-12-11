"""Read-only overview of one recorded scan's service evidence."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone


PRIORITIES = ("high", "medium", "unknown", "low")
ML_LEVELS = ("high", "medium", "unavailable", "low")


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


