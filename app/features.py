INSECURE_SERVICES = {"telnet", "ftp", "http", "mqtt"}
REMOTE_ADMIN_SERVICES = {"ssh", "rdp", "vnc"}


def extract_features(device: dict) -> dict:
    services = device.get("services", [])

    service_names = {
        (service.get("service_name") or "").lower()
        for service in services
    }

    ports = {
        int(service["port"])
        for service in services
        if service.get("port") is not None
    }

    has_telnet = int("telnet" in service_names)

    has_ftp = int("ftp" in service_names)

    has_http = int("http" in service_names)

    has_https = int("https" in service_names)

    has_mqtt = int("mqtt" in service_names)

    has_mqtts = int("mqtts" in service_names)

    has_remote_admin = int(
        bool(service_names.intersection(REMOTE_ADMIN_SERVICES))
    )

    insecure_service_count = (
        has_telnet
        + has_ftp
        + has_http
        + has_mqtt
    )

    return {
        "ip_address": device.get("ip_address"),
        "vendor": device.get("vendor") or "Unknown",
        "device_type": device.get("device_type") or "Unknown",
        "identity_confidence": device.get("identity_confidence") or 0.0,
        "open_port_count": len(ports),
        "service_count": len(services),
        "has_telnet": has_telnet,
        "has_ftp": has_ftp,
        "has_http": has_http,
        "has_https": has_https,
        "has_mqtt": has_mqtt,
        "has_mqtts": has_mqtts,
        "has_remote_admin": has_remote_admin,
        "insecure_service_count": insecure_service_count,
        "unknown_service_count": sum(
            1
            for service in services
            if not service.get("service_name")
        ),
    }
