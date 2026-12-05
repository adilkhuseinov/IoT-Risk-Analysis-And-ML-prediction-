from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SOURCE_ROOT = PROJECT_ROOT / "data" / "external" / "n_baiot"
OUTPUT_PATH = PROJECT_ROOT / "data" / "n_baiot_sample.csv"

ROWS_PER_FILE = 3000
RANDOM_STATE = 42


def label_from_path(path: Path) -> str:
    path_text = str(path).lower()

    if "benign_traffic" in path.name.lower():
        return "benign"

    if "gafgyt_attacks" in path_text:
        return "gafgyt"

    if "mirai_attacks" in path_text:
        return "mirai"

    raise ValueError(f"Unknown label for: {path}")


def device_from_path(path: Path) -> str:
    relative_parts = path.relative_to(SOURCE_ROOT).parts

    if len(relative_parts) >= 2:
        return relative_parts[1]

    return "unknown_device"

def main():
    files = sorted(SOURCE_ROOT.glob("**/*.csv"))

    selected_files = [
        path
        for path in files
        if (
            "benign_traffic.csv" in path.name
            or "gafgyt_attacks" in str(path)
            or "mirai_attacks" in str(path)
        )
    ]

    if not selected_files:
        raise RuntimeError("No N-BaIoT CSV files were found.")

    frames = []

    for path in selected_files:
        print(f"Reading {path}")

        dataframe = pd.read_csv(
            path,
            nrows=ROWS_PER_FILE,
        )

        dataframe["device_name"] = device_from_path(path)
        dataframe["behaviour_label"] = label_from_path(path)
        dataframe["source_file"] = str(
            path.relative_to(PROJECT_ROOT)
        )

        frames.append(dataframe)

    combined = pd.concat(frames, ignore_index=True)

    combined = combined.sample(
        frac=1,
        random_state=RANDOM_STATE,
    ).reset_index(drop=True)

    OUTPUT_PATH.parent.mkdir(exist_ok=True)

    combined.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    print()
    print("Saved:", OUTPUT_PATH)
    print("Rows:", len(combined))
    print()
    print(combined["behaviour_label"].value_counts())
    print()
    print("Devices:")
    print(combined["device_name"].nunique())


if __name__ == "__main__":
    main()
