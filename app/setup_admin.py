import getpass

from app.auth import create_user


username = input("Admin username: ").strip()
password = getpass.getpass("Admin password: ")
confirm_password = getpass.getpass("Confirm password: ")

if password != confirm_password:
    raise SystemExit("Passwords do not match.")

try:
    create_user(username, password, "admin")
    print(f"Admin account '{username}' created successfully.")
except Exception as error:
    print(f"Could not create account: {error}")
