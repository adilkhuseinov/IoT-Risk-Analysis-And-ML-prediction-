import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
DATABASE_PATH = DATA_DIR / "iot_risk.db"


def get_connection() -> sqlite3.Connection:
    DATA_DIR.mkdir(exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def init_db() -> None:
    with get_connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS user_account (
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_login_at TEXT
            );

            CREATE TABLE IF NOT EXISTS scan (
                scan_id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_by INTEGER NOT NULL,
                target_range TEXT NOT NULL,
                scan_mode TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                completed_at TEXT,
                error_message TEXT,
                FOREIGN KEY (created_by) REFERENCES user_account(user_id)
            );

            CREATE TABLE IF NOT EXISTS device_observation (
                device_id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id INTEGER NOT NULL,
                ip_address TEXT NOT NULL,
                mac_address TEXT,
                vendor TEXT,
                device_type TEXT,
                identity_confidence REAL,
                FOREIGN KEY (scan_id) REFERENCES scan(scan_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS service_observation (
                service_id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                service_name TEXT,
                product TEXT,
                version TEXT,
                extra_info TEXT,
                FOREIGN KEY (device_id) REFERENCES device_observation(device_id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS exposure_assessment (
                assessment_id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL UNIQUE,
                status TEXT NOT NULL CHECK (status IN ('available', 'candidate', 'unavailable')),
                prediction TEXT CHECK (prediction IN ('low', 'medium', 'high') OR prediction IS NULL),
                model_version TEXT,
                class_score REAL,
                baseline_score REAL,
                profile_id TEXT,
                reason TEXT NOT NULL,
                features_json TEXT NOT NULL,
                path_features_json TEXT NOT NULL,
                assessed_at TEXT NOT NULL,
                FOREIGN KEY (device_id) REFERENCES device_observation(device_id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS risk_assessment (
                assessment_id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                risk_level TEXT NOT NULL
                    CHECK (risk_level IN ('low', 'medium', 'high', 'unknown')),
                confidence REAL,
                explanation TEXT NOT NULL,
                rule_version TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (device_id) REFERENCES device_observation(device_id)
                    ON DELETE CASCADE
            );

	    CREATE TABLE IF NOT EXISTS model_prediction (
                prediction_id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id INTEGER NOT NULL,
                predicted_risk TEXT NOT NULL
                    CHECK (predicted_risk IN ('low', 'medium', 'high')),
                confidence REAL NOT NULL,
                probabilities_json TEXT NOT NULL,
                model_version TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (device_id) REFERENCES device_observation(device_id)
                    ON DELETE CASCADE
            );


            CREATE TABLE IF NOT EXISTS recommendation (
                recommendation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id INTEGER NOT NULL,
                message TEXT NOT NULL,
                priority TEXT NOT NULL,
                requires_confirmation INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (assessment_id) REFERENCES risk_assessment(assessment_id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_event (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES user_account(user_id)
            );

            CREATE TABLE IF NOT EXISTS attack_capture (
                capture_id INTEGER PRIMARY KEY AUTOINCREMENT,
                relative_dir TEXT NOT NULL,
                capture_sha256 TEXT NOT NULL UNIQUE,
                model_version TEXT NOT NULL,
                flow_count INTEGER NOT NULL,
                imported_by INTEGER NOT NULL,
                imported_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (imported_by) REFERENCES user_account(user_id)
            );

            CREATE TABLE IF NOT EXISTS attack_flow (
                flow_id INTEGER PRIMARY KEY AUTOINCREMENT,
                capture_id INTEGER NOT NULL,
                uid TEXT NOT NULL,
                start_time_utc TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                dst_port INTEGER NOT NULL,
                service TEXT NOT NULL,
                raw_category TEXT NOT NULL,
                category TEXT,
                evaluation_status TEXT NOT NULL CHECK (evaluation_status IN ('supported', 'unavailable')),
                class_score REAL NOT NULL,
                reason TEXT NOT NULL,
                UNIQUE (capture_id, uid),
                FOREIGN KEY (capture_id) REFERENCES attack_capture(capture_id) ON DELETE CASCADE
            );
            """
        )

        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(service_observation)")
        }
        if "extra_info" not in columns:
            connection.execute(
                "ALTER TABLE service_observation ADD COLUMN extra_info TEXT"
            )


if __name__ == "__main__":
    init_db()
    print(f"Database initialized at: {DATABASE_PATH}")
