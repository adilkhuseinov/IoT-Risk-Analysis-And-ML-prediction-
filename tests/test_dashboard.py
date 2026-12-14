import sqlite3

from app.dashboard import describe_device_identity, load_devices, load_scans


def test_unknown_identity_is_separate_from_service_hint():
    identity = describe_device_identity({
        "mac_address": "aa:bb:cc:dd:ee:ff",
        "vendor": "locally administered",
        "device_type": "Unknown",
        "services": [{"port": 80, "service_name": "http"}],
    })
    assert identity["display_mac"] == "aa:bb:cc:dd:ee:ff"
    assert identity["display_vendor"] == "Unknown vendor"
    assert identity["display_device_type"] == "Unknown device"
    assert identity["service_identity_hint"] == "Web service host"
    assert identity["identity_confidence_text"] == "Not measured"

    misleading_port = describe_device_identity({
        "vendor": "Unknown: locally administered", "device_type": "Unknown",
        "services": [{"port": 23, "service_name": "echo"}],
    })
    assert misleading_port["service_identity_hint"] == "Service observed; device type unknown"


def test_recorded_identity_score_and_low_score():
    source = {"vendor": "Example Vendor", "device_type": "Camera",
              "identity_confidence": 0.95, "services": []}
    described = describe_device_identity(source)
    assert described["display_device_type"] == "Camera"
    assert described["identity_confidence_text"] == "0.95 (recorded score; not calibrated)"
    assert describe_device_identity({**source, "identity_confidence": 0.2})["display_device_type"] == "Unknown device"


def test_dashboard_lists_one_scan_and_one_host_per_device():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.executescript(
        """
        CREATE TABLE scan (scan_id INTEGER, target_range TEXT, scan_mode TEXT,
                           status TEXT, completed_at TEXT);
        CREATE TABLE device_observation (device_id INTEGER, scan_id INTEGER,
                                         ip_address TEXT, mac_address TEXT, vendor TEXT,
                                         device_type TEXT, identity_confidence REAL);
        CREATE TABLE service_observation (device_id INTEGER, port INTEGER,
                                          protocol TEXT, service_name TEXT);
        INSERT INTO scan VALUES
            (1, '172.28.0.0/24', 'nmap', 'completed', '2026-12-09T00:00:00+00:00'),
            (2, '172.28.0.0/24', 'nmap', 'completed', '2026-12-10T00:00:00+00:00'),
            (3, '172.28.0.0/24', 'nmap', 'failed', NULL);
        INSERT INTO device_observation VALUES
            (10, 1, '172.28.0.10', NULL, NULL, NULL, NULL),
            (20, 2, '172.28.0.20', 'aa:bb:cc:dd:ee:ff', NULL, NULL, NULL),
            (21, 2, '172.28.0.21', NULL, NULL, NULL, NULL);
        INSERT INTO service_observation VALUES
            (20, 21, 'tcp', 'ftp'),
            (20, 80, 'tcp', 'http');
        """
    )

    assert [row["scan_id"] for row in load_scans(connection)] == [2, 1]
    devices = load_devices(connection, 2)
    assert len(devices) == 2
    assert next(row for row in devices if row["device_id"] == 20)["service_count"] == 2
    assert next(row for row in devices if row["device_id"] == 20)["display_mac"] == "aa:bb:cc:dd:ee:ff"
    assert next(row for row in devices if row["device_id"] == 21)["display_device_type"] == "Unknown device"
    assert len(load_devices(connection, 1)) == 1
    connection.close()
