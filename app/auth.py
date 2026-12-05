from datetime import datetime, timezone

import bcrypt

from app.database import get_connection


def hash_password(password: str) -> str:
    password_bytes = password.encode("utf-8")
    hashed = bcrypt.hashpw(password_bytes, bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(
        password.encode("utf-8"),
        password_hash.encode("utf-8"),
    )


def create_user(username: str, password: str, role: str) -> None:
    if role not in {"admin", "viewer"}:
        raise ValueError("Role must be 'admin' or 'viewer'.")

    if len(password) < 8:
        raise ValueError("Password must contain at least 8 characters.")

    password_hash = hash_password(password)

    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO user_account (username, password_hash, role)
            VALUES (?, ?, ?)
            """,
            (username, password_hash, role),
        )


def authenticate_user(username: str, password: str):
    with get_connection() as connection:
        user = connection.execute(
            """
            SELECT user_id, username, password_hash, role, is_active
            FROM user_account
            WHERE username = ?
            """,
            (username,),
        ).fetchone()

        if user is None:
            return None

        if not user["is_active"]:
            return None

        if not verify_password(password, user["password_hash"]):
            return None

        connection.execute(
            """
            UPDATE user_account
            SET last_login_at = ?
            WHERE user_id = ?
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                user["user_id"],
            ),
        )

        return {
            "user_id": user["user_id"],
            "username": user["username"],
            "role": user["role"],
        }
