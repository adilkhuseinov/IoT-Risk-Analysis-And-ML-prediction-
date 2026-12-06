import sqlite3
from unittest.mock import patch

from app import database
from app.export_exposure_review import review_rows


def test_existing_database_migrates_and_export_includes_extra_info(tmp_path):
    db_path = tmp_path / "iot_risk.db"
    with sqlite3.connect(db_path) as connection:
        connection.execute(
            """CREATE TABLE service_observation (
                service_id INTEGER PRIMARY KEY,
                device_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                service_name TEXT,
                product TEXT,
                version TEXT
            )"""
        )

    with patch.object(database, "DATA_DIR", tmp_path), patch.object(
        database, "DATABASE_PATH", db_path
    ):
        database.init_db()
        with database.get_connection() as connection:
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(service_observation)")
            }
            assert "extra_info" in columns

            connection.execute(
                "INSERT INTO user_account (username, password_hash, role) "
                "VALUES ('reviewer', 'test', 'admin')"
            )
            connection.execute(
                """INSERT INTO scan (created_by, target_range, scan_mode, status)
                   VALUES (1, '172.28.0.0/24', 'nmap', 'completed')"""
            )
            connection.execute(
                """INSERT INTO device_observation (scan_id, ip_address)
                   VALUES (1, '172.28.0.50')"""
            )
            connection.execute(
                """INSERT INTO service_observation
                   (device_id, port, protocol, service_name, product, extra_info)
                   VALUES (1, 21, 'tcp', 'ftp', 'vsftpd',
                           'broken: both local and anonymous access disabled!')"""
            )

            rows = review_rows(connection, 1, "simulated")

    assert len(rows) == 1
    assert rows[0]["has_ftp"] == 1
    assert rows[0]["observed_services"] == (
        "21/tcp ftp vsftpd "
        "(broken: both local and anonymous access disabled!)"
    )
