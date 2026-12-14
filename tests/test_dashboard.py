import sqlite3

from app.dashboard import infer_device_identity, load_devices, load_scans, priority_counts


def test_infer_device_identity_for_locally_administered_mac():
    identity = infer_device_identity({
        "vendor": "locally administered",
        "device_type": "Unknown",
        "services": [{"port": 80, "service_name": "http"}],
    })
    assert identity == ("Locally managed device", "Web-connected device")


def test_dashboard_counts_one_scan_and_one_host_per_device():
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.executescript(
        """
        CREATE TABLE scan (scan_id INTEGER, target_range TEXT, scan_mode TEXT,
                           status TEXT, completed_at TEXT);
        CREATE TABLE device_observation (device_id INTEGER, scan_id INTEGER,
                                         ip_address TEXT, vendor TEXT,
                                         device_type TEXT, identity_confidence REAL);
        CREATE TABLE service_observation (device_id INTEGER, port INTEGER,
                                          protocol TEXT, service_name TEXT);
        CREATE TABLE risk_assessment (assessment_id INTEGER, device_id INTEGER,
                                      risk_level TEXT, explanation TEXT,
                                      rule_version TEXT);
        INSERT INTO scan VALUES
            (1, '172.28.0.0/24', 'nmap', 'completed', '2026-12-09T00:00:00+00:00'),
            (2, '172.28.0.0/24', 'nmap', 'completed', '2026-12-10T00:00:00+00:00'),
            (3, '172.28.0.0/24', 'nmap', 'failed', NULL);
        INSERT INTO device_observation VALUES
            (10, 1, '172.28.0.10', NULL, NULL, NULL),
            (20, 2, '172.28.0.20', NULL, NULL, NULL),
            (21, 2, '172.28.0.21', NULL, NULL, NULL);
        INSERT INTO service_observation VALUES
            (20, 21, 'tcp', 'ftp'),
            (20, 80, 'tcp', 'http');
        INSERT INTO risk_assessment VALUES
            (1, 10, 'low', 'Earlier scan', 'v1'),
            (2, 20, 'high', 'Two insecure services', 'v1');
        """
    )

    assert [row["scan_id"] for row in load_scans(connection)] == [2, 1]
    devices = load_devices(connection, 2)
    assert len(devices) == 2
    assert priority_counts(devices) == {
        "high": 1, "medium": 0, "unknown": 1, "low": 0
    }
    assert next(row for row in devices if row["device_id"] == 20)["service_count"] == 2
    assert priority_counts(load_devices(connection, 1))["low"] == 1
    connection.close()
