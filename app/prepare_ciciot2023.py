from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SOURCE_ROOT = PROJECT_ROOT / "data" / "external" / "ciciot2023" / "CSV"
OUTPUT_PATH = PROJECT_ROOT / "data" / "ciciot2023_sample.csv"

ROWS_PER_FILE = 2000
RANDOM_STATE = 42


def get_label(path: Path) -> int:
    if path.parent.name == "Benign_Final":
        return 0

    return 1


def main():
    files = sorted(SOURCE_ROOT.glob("**/*.csv"))

    if not files:
        raise RuntimeError("No CICIoT2023 CSV files found.")

    frames = []

    for index, path in enumerate(files, start=1):
        print(f"[{index}/{len(files)}] Reading {path}")

        dataframe = pd.read_csv(
            path,
            nrows=ROWS_PER_FILE,
        )

        dataframe["behaviour_label"] = get_label(path)
        dataframe["scenario"] = path.parent.name
        dataframe["source_file"] = str(
            path.relative_to(PROJECT_ROOT)
        )

        frames.append(dataframe)

    combined = pd.concat(frames, ignore_index=True)

    combined = combined.sample(
        frac=1,
        random_state=RANDOM_STATE,
    ).reset_index(drop=True)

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
    print("Scenarios:", combined["scenario"].nunique())


if __name__ == "__main__":
    main()
