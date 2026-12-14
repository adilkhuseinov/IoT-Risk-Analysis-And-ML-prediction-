import re
import sqlite3
from contextlib import closing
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


USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


class AccountError(ValueError):
    """A rejected account-management request with a user-readable reason."""


def list_users() -> list[dict]:
    with closing(get_connection()) as connection:
        rows = connection.execute(
            """
            SELECT user_id, username, role, is_active, created_at, last_login_at
            FROM user_account ORDER BY username COLLATE NOCASE
            """
        ).fetchall()
    return [dict(row) for row in rows]


def create_account(actor_id: int, username: str, password: str, role: str) -> None:
    username = username.strip()
    if not USERNAME_PATTERN.match(username):
        raise AccountError("Username must be 3-32 characters: letters, digits, dot, dash or underscore.")
    if role not in {"admin", "viewer"}:
        raise AccountError("Role must be admin or viewer.")
    if len(password) < 8:
        raise AccountError("Password must contain at least 8 characters.")
    password_hash = hash_password(password)
    try:
        with closing(get_connection()) as connection:
            with connection:
                connection.execute(
                    "INSERT INTO user_account (username, password_hash, role) VALUES (?, ?, ?)",
                    (username, password_hash, role),
                )
                connection.execute(
                    "INSERT INTO audit_event (user_id, event_type, description) VALUES (?, ?, ?)",
                    (actor_id, "account_created", f"username={username};role={role}"),
                )
    except sqlite3.IntegrityError as error:
        raise AccountError("That username already exists.") from error


def set_account_active(actor_id: int, user_id: int, active: bool) -> str:
    """Activate or deactivate an account; returns the affected username."""
    with closing(get_connection()) as connection:
        with connection:
            target = connection.execute(
                "SELECT user_id, username, role, is_active FROM user_account WHERE user_id = ?",
                (user_id,),
            ).fetchone()
            if target is None:
                raise AccountError("Account not found.")
            if not active:
                if target["user_id"] == actor_id:
                    raise AccountError("You cannot deactivate your own account.")
                if target["role"] == "admin" and target["is_active"]:
                    remaining = connection.execute(
                        "SELECT COUNT(*) FROM user_account WHERE role = 'admin' AND is_active = 1 AND user_id != ?",
                        (user_id,),
                    ).fetchone()[0]
                    if remaining == 0:
                        raise AccountError("At least one active administrator must remain.")
            connection.execute(
                "UPDATE user_account SET is_active = ? WHERE user_id = ?",
                (int(active), user_id),
            )
            connection.execute(
                "INSERT INTO audit_event (user_id, event_type, description) VALUES (?, ?, ?)",
                (actor_id, "account_activated" if active else "account_deactivated",
                 f"username={target['username']}"),
            )
    return target["username"]
