import json


from datetime import datetime, timezone
from app.real_scanner import run_real_scan
from app.database import get_connection
from app.demo_scanner import run_demo_scan
from app.features import extract_features
from app.ml_model import predict_risk
from app.risk_engine import assess_device


def _save_scan(
    user_id: int,
    target_range: str,
    scan_mode: str,
    scanner,
) -> int:
    scan = scanner(target_range)

    now = datetime.now(timezone.utc).isoformat()
    started_at = scan.get("started_at", now)
    completed_at = scan.get("completed_at", now)

    with get_connection() as connection:
        cursor = connection.execute(
            """
            INSERT INTO scan (
                created_by,
                target_range,
                scan_mode,
                status,
                started_at,
                completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                scan["target_range"],
                scan_mode,
                "completed",
                started_at,
                completed_at,
            ),
        )

        scan_id = cursor.lastrowid

        for device in scan["devices"]:
            cursor = connection.execute(
                """
                INSERT INTO device_observation (
                    scan_id,
                    ip_address,
                    mac_address,
                    vendor,
                    device_type,
                    identity_confidence
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    device["ip_address"],
                    device["mac_address"],
                    device["vendor"],
                    device["device_type"],
                    device["identity_confidence"],
                ),
            )

            device_id = cursor.lastrowid

            for service in device["services"]:
                connection.execute(
                    """
                    INSERT INTO service_observation (
                        device_id,
                        port,
                        protocol,
                        service_name,
                        product,
                        version,
                        extra_info
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        device_id,
                        service["port"],
                        service["protocol"],
                        service["service_name"],
                        service["product"],
                        service["version"],
                        service.get("extra_info"),
                    ),
                )

            rule_assessment = assess_device(
                device,
                device["services"],
            )

            rule_cursor = connection.execute(
                """
                INSERT INTO risk_assessment (
                    device_id,
                    risk_level,
                    confidence,
                    explanation,
                    rule_version
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    device_id,
                    rule_assessment["risk_level"],
                    rule_assessment["confidence"],
                    rule_assessment["explanation"],
                    rule_assessment["rule_version"],
                ),
            )

            assessment_id = rule_cursor.lastrowid

            for recommendation in rule_assessment["recommendations"]:
                connection.execute(
                    """
                    INSERT INTO recommendation (
                        assessment_id,
                        message,
                        priority,
                        requires_confirmation
                    )
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        assessment_id,
                        recommendation["message"],
                        recommendation["priority"],
                        recommendation["requires_confirmation"],
                    ),
                )

            features = extract_features(device)
            model_prediction = predict_risk(features)

            connection.execute(
                """
                INSERT INTO model_prediction (
                    device_id,
                    predicted_risk,
                    confidence,
                    probabilities_json,
                    model_version
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    device_id,
                    model_prediction["risk_level"],
                    model_prediction["confidence"],
                    json.dumps(model_prediction["probabilities"]),
                    model_prediction["model_version"],
                ),
            )

        connection.execute(
            """
            INSERT INTO audit_event (
                user_id,
                event_type,
                description
            )
            VALUES (?, ?, ?)
            """,
            (
                user_id,
		        f"{scan_mode}_scan_completed",
		        f"Completed {scan_mode} scan for {target_range}",
            ),

	    )
    return scan_id


def save_demo_scan(user_id: int, target_range: str) -> int:
    return _save_scan(
        user_id,
        target_range,
        "demo",
        run_demo_scan,
    )


def save_real_scan(user_id: int, target_range: str) -> int:
    return _save_scan(
        user_id,
        target_range,
        "nmap",
        run_real_scan,
    )


