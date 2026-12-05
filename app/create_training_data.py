import csv
import random
from pathlib import Path


OUTPUT_PATH = Path(__file__).resolve().parent.parent / "data" / "training_data.csv"

FEATURE_COLUMNS = [
    "identity_confidence",
    "open_port_count",
    "service_count",
    "has_telnet",
    "has_ftp",
    "has_http",
    "has_https",
    "has_remote_admin",
    "insecure_service_count",
    "unknown_service_count",
]


def create_rows():
    random_generator = random.Random(42)
    rows = []

    for _ in range(40):
        rows.append(
            {
                "identity_confidence": round(
                    random_generator.uniform(0.75, 0.99), 2
                ),
                "open_port_count": random_generator.randint(0, 2),
                "service_count": random_generator.randint(0, 2),
                "has_telnet": 0,
                "has_ftp": 0,
                "has_http": random_generator.randint(0, 1),
                "has_https": random_generator.randint(0, 1),
                "has_remote_admin": 0,
                "insecure_service_count": random_generator.randint(0, 1),
                "unknown_service_count": 0,
                "risk_level": "low",
            }
        )

    for _ in range(40):
        rows.append(
            {
                "identity_confidence": round(
                    random_generator.uniform(0.50, 0.85), 2
                ),
                "open_port_count": random_generator.randint(2, 5),
                "service_count": random_generator.randint(2, 5),
                "has_telnet": 0,
                "has_ftp": random_generator.randint(0, 1),
                "has_http": 1,
                "has_https": random_generator.randint(0, 1),
                "has_remote_admin": random_generator.randint(0, 1),
                "insecure_service_count": 1,
                "unknown_service_count": random_generator.randint(0, 1),
                "risk_level": "medium",
            }
        )

    for _ in range(40):
        rows.append(
            {
                "identity_confidence": round(
                    random_generator.uniform(0.20, 0.65), 2
                ),
                "open_port_count": random_generator.randint(4, 10),
                "service_count": random_generator.randint(4, 10),
                "has_telnet": random_generator.randint(0, 1),
                "has_ftp": random_generator.randint(0, 1),
                "has_http": 1,
                "has_https": random_generator.randint(0, 1),
                "has_remote_admin": 1,
                "insecure_service_count": random_generator.randint(1, 3),
                "unknown_service_count": random_generator.randint(0, 3),
                "risk_level": "high",
            }
        )

    return rows


def main():
    OUTPUT_PATH.parent.mkdir(exist_ok=True)

    rows = create_rows()

    with OUTPUT_PATH.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=FEATURE_COLUMNS + ["risk_level"],
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"Created {len(rows)} rows at {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
