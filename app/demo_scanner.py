from datetime import datetime, timezone


def run_demo_scan(target_range: str) -> dict:
    now = datetime.now(timezone.utc).isoformat()

    return {
        "target_range": target_range,
        "started_at": now,
        "completed_at": now,
        "devices": [
            {
                "ip_address": "192.168.1.1",
                "mac_address": "AA:BB:CC:11:22:33",
                "vendor": "Example Router Vendor",
                "device_type": "Router",
                "identity_confidence": 0.95,
                "services": [
                    {
                        "port": 22,
                        "protocol": "tcp",
                        "service_name": "ssh",
                        "product": "OpenSSH",
                        "version": "9.0",
                    },
                    {
                        "port": 443,
                        "protocol": "tcp",
                        "service_name": "https",
                        "product": "Example HTTPS",
                        "version": None,
                    },
                ],
            },
            {
                "ip_address": "192.168.1.10",
                "mac_address": "AA:BB:CC:44:55:66",
                "vendor": "Example Camera Vendor",
                "device_type": "IP Camera",
                "identity_confidence": 0.72,
                "services": [
                    {
                        "port": 23,
                        "protocol": "tcp",
                        "service_name": "telnet",
                        "product": None,
                        "version": None,
                    },
                    {
                        "port": 80,
                        "protocol": "tcp",
                        "service_name": "http",
                        "product": "Example Web Server",
                        "version": None,
                    },
                ],
            },
            {
                "ip_address": "192.168.1.25",
                "mac_address": "AA:BB:CC:77:88:99",
                "vendor": "Unknown",
                "device_type": "Unknown",
                "identity_confidence": 0.25,
                "services": [],
            },
        ],
    }
