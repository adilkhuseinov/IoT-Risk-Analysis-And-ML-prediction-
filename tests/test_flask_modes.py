import csv
import io

from app import database
from app.auth import create_user
from app.scan_service import save_demo_scan
from app.web import create_app


def test_flask_dashboard_and_csv_show_ml_only_even_with_legacy_rule_records(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "modes.db")
    app = create_app({"TESTING": True, "SECRET_KEY": "mode-test"})
    create_user("viewer", "view-password-123", "viewer")
    with database.get_connection() as connection:
        user_id = connection.execute("SELECT user_id FROM user_account").fetchone()[0]
        connection.execute(
            "INSERT INTO scan (scan_id, created_by, target_range, scan_mode, status, completed_at) "
            "VALUES (14, ?, '172.28.0.0/24', 'nmap', 'completed', '2026-12-08')",
            (user_id,),
        )
        connection.executemany(
            "INSERT INTO device_observation (device_id, scan_id, ip_address) VALUES (?, 14, ?)",
            ((1, "172.28.0.40"), (2, "172.28.0.20")),
        )
        connection.executemany(
            "INSERT INTO service_observation (device_id, port, protocol, service_name) "
            "VALUES (?, ?, 'tcp', ?)",
            ((1, 23, "telnet"), (2, 21, "echo"), (2, 23, "echo"), (2, 80, "echo")),
        )
        connection.executemany(
            "INSERT INTO risk_assessment (device_id, risk_level, explanation, rule_version) "
            "VALUES (?, ?, ?, 'rules-v1')",
            ((1, "high", "Telnet is exposed."), (2, "low", "No high-risk indicators.")),
        )

    client = app.test_client()
    with client.session_transaction() as session:
        session["user_id"] = user_id
    client.get("/?mode=ml&scan_id=14")
    with client.session_transaction() as session:
        token = session["csrf_token"]

    ml_page = client.get("/?mode=ml&scan_id=14")
    assert ml_page.status_code == 200
    assert b"scan-exposure-rf-v4-reviewed" in ml_page.data
    assert b"Unavailable" in ml_page.data
    assert b"Rule explanation" not in ml_page.data
    assert b"rules-v1" not in ml_page.data
    assert client.get("/inventory?mode=ml&scan_id=14").status_code == 200
    ml_csv = list(csv.DictReader(io.StringIO(
        client.post("/export.csv", data={"csrf_token": token, "mode": "ml",
                                         "scan_id": 14, "confirmed": "yes"}).get_data(as_text=True))))
    assert {row["ip_address"] for row in ml_csv} == {"172.28.0.40", "172.28.0.20"}
    assert "experimental_ml_exposure" in ml_csv[0]
    assert {row["assessment_source"] for row in ml_csv} == {"recalculated"}
    assert "advice" in ml_csv[0] and "advice_evidence" in ml_csv[0]
    assert "rule_priority" not in ml_csv[0]
    assert {row["experimental_ml_exposure"] for row in ml_csv} >= {"unavailable"}

    legacy_link = client.get("/?mode=rules&scan_id=14")
    assert legacy_link.status_code == 200
    assert b"Rule priorities" not in legacy_link.data
    assert b"Rule explanation" not in legacy_link.data
    assert b"Experimental ML exposure" in legacy_link.data


def test_login_keeps_direct_ml_view_request(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "login-modes.db")
    app = create_app({"TESTING": True, "SECRET_KEY": "mode-login-test"})
    create_user("viewer", "view-password-123", "viewer")
    client = app.test_client()
    assert client.get("/?mode=ml").status_code == 302
    client.get("/login")
    with client.session_transaction() as session:
        token = session["csrf_token"]
    response = client.post("/login", data={"username": "viewer",
                                           "password": "view-password-123",
                                           "csrf_token": token})
    assert response.status_code == 302
    assert "mode=ml" in response.location
    assert b"ML exposure dashboard" in client.get(response.location).data


def test_new_non_lab_scan_classifies_supported_devices_with_scope_note(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "new-scan.db")
    app = create_app({"TESTING": True, "SECRET_KEY": "new-scan-test"})
    create_user("admin", "test-password-123", "admin")
    with database.get_connection() as connection:
        user_id = connection.execute("SELECT user_id FROM user_account").fetchone()[0]
    scan_id = save_demo_scan(user_id, "192.168.1.0/24")
    with database.get_connection() as connection:
        router_id = connection.execute(
            "SELECT device_id FROM device_observation WHERE scan_id = ? AND ip_address = ?",
            (scan_id, "192.168.1.1"),
        ).fetchone()[0]
        unidentified_id = connection.execute(
            "SELECT device_id FROM device_observation WHERE scan_id = ? AND ip_address = ?",
            (scan_id, "192.168.1.25"),
        ).fetchone()[0]
    client = app.test_client()
    with client.session_transaction() as session:
        session["user_id"] = user_id
    page = client.get(f"/?mode=ml&scan_id={scan_id}&device_id={router_id}")
    assert page.status_code == 200
    assert b"Experimental estimate outside the reviewed lab profiles" in page.data
    assert b"AA:BB:CC:11:22:33" in page.data
    assert b"Unknown device" in page.data
    assert b"0.95 (recorded score; not calibrated)" in page.data
    with client.session_transaction() as session:
        token = session["csrf_token"]
    records = list(csv.DictReader(io.StringIO(
        client.post("/export.csv", data={"csrf_token": token, "mode": "ml",
                                         "scan_id": scan_id, "confirmed": "yes"}).get_data(as_text=True))))
    assert {row["ip_address"] for row in records} == {"192.168.1.1", "192.168.1.10", "192.168.1.25"}
    assert len({row["ip_address"] for row in records if row["experimental_ml_status"] == "candidate"}) == 2
    assert len({row["ip_address"] for row in records if row["experimental_ml_exposure"] == "unavailable"}) == 1
    assert all(row["experimental_ml_exposure"] in {"low", "medium", "high"}
               for row in records if row["experimental_ml_status"] == "candidate")
    unknown_detail = client.get(f"/?mode=ml&scan_id={scan_id}&device_id={unidentified_id}")
    assert b"Unknown device" in unknown_detail.data
    assert b"0.25 (recorded score; not calibrated)" in unknown_detail.data
    assert b"No open services were recorded; check scan coverage" in unknown_detail.data
