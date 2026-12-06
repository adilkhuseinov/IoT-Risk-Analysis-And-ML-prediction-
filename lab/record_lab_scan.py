"""Save one authorised Docker-lab scan and export unlabeled review rows."""

import csv
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.database import get_connection, init_db  # noqa: E402
from app.export_exposure_review import FIELDNAMES, review_rows  # noqa: E402
from app.scan_service import save_real_scan  # noqa: E402


def main() -> None:
    init_db()
    with get_connection() as connection:
        admin = connection.execute(
            "SELECT user_id FROM user_account "
            "WHERE role = 'admin' AND is_active = 1 "
            "ORDER BY user_id LIMIT 1"
        ).fetchone()
    if admin is None:
        raise RuntimeError("No active admin account exists for recording the scan")

    scan_id = save_real_scan(admin["user_id"], "172.28.0.0/24")
    output_path = PROJECT_ROOT / "data" / f"exposure_review_scan_{scan_id}.csv"

    with get_connection() as connection:
        rows = review_rows(connection, scan_id, "simulated")

    with output_path.open("x", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Scan ID: {scan_id}")
    print(f"Observed devices: {len(rows)}")
    print(f"Review file: {output_path}")


if __name__ == "__main__":
    main()
