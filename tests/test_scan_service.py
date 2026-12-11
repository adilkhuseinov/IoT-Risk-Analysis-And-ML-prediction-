from app import database
from app.auth import create_user
from app.scan_service import save_demo_scan


def test_new_scan_saves_rule_evidence_without_legacy_model(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "scan.db")
    database.init_db()
    create_user("admin", "test-password-123", "admin")
    with database.get_connection() as connection:
        user_id = connection.execute("SELECT user_id FROM user_account").fetchone()[0]

    scan_id = save_demo_scan(user_id, "192.168.1.0/24")
    with database.get_connection() as connection:
        assert connection.execute("SELECT COUNT(*) FROM device_observation WHERE scan_id=?",
                                  (scan_id,)).fetchone()[0] == 3
        assert connection.execute("SELECT COUNT(*) FROM risk_assessment").fetchone()[0] == 3
        assert connection.execute("SELECT COUNT(*) FROM model_prediction").fetchone()[0] == 0
