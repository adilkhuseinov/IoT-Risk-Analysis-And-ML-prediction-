import getpass

from app.auth import create_user


username = input("Username: ").strip()
role = input("Role (admin/viewer): ").strip().lower()

if role not in {"admin", "viewer"}:
    raise SystemExit("Role must be admin or viewer.")

password = getpass.getpass("Password: ")
confirm_password = getpass.getpass("Confirm password: ")

if password != confirm_password:
    raise SystemExit("Passwords do not match.")

try:
    create_user(username, password, role)
    print(f"{role.title()} account '{username}' created successfully.")
except Exception as error:
    print(f"Could not create account: {error}")
