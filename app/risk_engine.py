RISK_RULE_VERSION = "rules-v1"


def assess_device(device: dict, services: list[dict]) -> dict:
    service_names = {
        (service.get("service_name") or "").lower()
        for service in services
    }

    reasons = []
    recommendations = []
    score = 0

    if "telnet" in service_names:
        score += 4
        reasons.append("Telnet is exposed.")
        recommendations.append(
            {
                "message": "Disable Telnet and use a secure administration protocol.",
                "priority": "high",
                "requires_confirmation": 1,
            }
        )

    if "ftp" in service_names:
        score += 3
        reasons.append("FTP is exposed.")
        recommendations.append(
            {
                "message": "Replace unencrypted FTP with a secure file-transfer method.",
                "priority": "high",
                "requires_confirmation": 1,
            }
        )

    if "http" in service_names:
        score += 2
        reasons.append("Unencrypted HTTP is exposed.")
        recommendations.append(
            {
                "message": "Verify whether HTTPS is available and required.",
                "priority": "medium",
                "requires_confirmation": 0,
            }
        )

    if "mqtt" in service_names:
        score += 2
        reasons.append("Unencrypted MQTT is exposed.")
        recommendations.append(
            {
                "message": "Review whether MQTT should use TLS and require authentication.",
                "priority": "medium",
                "requires_confirmation": 1,
            }
        )

    remote_admin_services = {"ssh", "rdp", "vnc"}
    exposed_remote_admin = service_names.intersection(remote_admin_services)

    if exposed_remote_admin:
        score += 2
        names = ", ".join(sorted(exposed_remote_admin))
        reasons.append(f"Remote administration service detected: {names}.")
        recommendations.append(
            {
                "message": "Verify that remote administration is necessary and restricted.",
                "priority": "medium",
                "requires_confirmation": 1,
            }
        )

    if len(services) >= 6:
        score += 2
        reasons.append("The device exposes several services.")
        recommendations.append(
            {
                "message": "Review whether all exposed services are necessary.",
                "priority": "medium",
                "requires_confirmation": 0,
            }
        )

    confidence = device.get("identity_confidence")

    if confidence is not None and confidence < 0.5:
        reasons.append("Device identification confidence is low.")

    if not services:
        reasons.append("No service evidence was available.")

    if not reasons:
        reasons.append("No high-risk exposure indicators were detected.")

    if not services and confidence is not None and confidence < 0.5:
        risk_level = "unknown"
    elif score >= 4:
        risk_level = "high"
    elif score >= 2:
        risk_level = "medium"
    else:
        risk_level = "low"

    explanation = " ".join(reasons)

    return {
        "risk_level": risk_level,
        "confidence": confidence,
        "explanation": explanation,
        "rule_version": RISK_RULE_VERSION,
        "recommendations": recommendations,
    }
