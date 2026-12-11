import csv
import io

from app import database
from app.auth import create_user
from app.web import create_app


def test_flask_dashboard_and_csv_show_only_selected_assessment(tmp_path, monkeypatch):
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

    ml_page = client.get("/?mode=ml&scan_id=14")
    assert ml_page.status_code == 200
    assert b"scan-exposure-rf-v3-reviewed" in ml_page.data
    assert b"Unavailable" in ml_page.data
    assert b"Rule explanation" not in ml_page.data
    assert b"rules-v1" not in ml_page.data
    assert client.get("/inventory?mode=ml&scan_id=14").status_code == 200
    ml_csv = list(csv.DictReader(io.StringIO(
        client.get("/export.csv?mode=ml&scan_id=14").get_data(as_text=True))))
    assert len(ml_csv) == 2
    assert "experimental_ml_exposure" in ml_csv[0]
    assert "rule_priority" not in ml_csv[0]
    assert {row["experimental_ml_exposure"] for row in ml_csv} >= {"unavailable"}

    rules_page = client.get("/?mode=rules&scan_id=14")
    assert rules_page.status_code == 200
    assert b"Telnet is exposed." in rules_page.data
    assert b"scan-exposure-rf-v3-reviewed" not in rules_page.data
    assert b"ML scope" not in rules_page.data
    rules_csv = list(csv.DictReader(io.StringIO(
        client.get("/export.csv?mode=rules&scan_id=14").get_data(as_text=True))))
    assert "rule_priority" in rules_csv[0]
    assert "experimental_ml_exposure" not in rules_csv[0]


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
