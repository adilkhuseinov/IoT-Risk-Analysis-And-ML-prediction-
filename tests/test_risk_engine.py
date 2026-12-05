from app.risk_engine import assess_device


def test_telnet_device_is_high_risk():
    device = {
        "identity_confidence": 0.9,
    }

    services = [
        {
            "port": 23,
            "service_name": "telnet",
        }
    ]

    result = assess_device(device, services)

    assert result["risk_level"] == "high"
    assert "Telnet" in result["explanation"]


def test_secure_device_is_low_risk():
    device = {
        "identity_confidence": 0.95,
    }

    services = [
        {
            "port": 443,
            "service_name": "https",
        }
    ]

    result = assess_device(device, services)

    assert result["risk_level"] == "low"


def test_uncertain_device_is_unknown():
    device = {
        "identity_confidence": 0.2,
    }

    result = assess_device(device, [])

    assert result["risk_level"] == "unknown"
