from pathlib import Path

import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parent.parent
INPUT_PATH = PROJECT_ROOT / "data" / "ciciot2023_sample.csv"
OUTPUT_PATH = PROJECT_ROOT / "data" / "ciciot2023_balanced.csv"

RANDOM_STATE = 42


def main():
    dataframe = pd.read_csv(INPUT_PATH)

    benign = dataframe[
        dataframe["behaviour_label"] == 0
    ]

    attack = dataframe[
        dataframe["behaviour_label"] == 1
    ]

    attack_sample = attack.sample(
        n=min(len(attack), len(benign)),
        random_state=RANDOM_STATE,
    )

    balanced = pd.concat(
        [
            benign,
            attack_sample,
        ],
        ignore_index=True,
    )

    balanced = balanced.sample(
        frac=1,
        random_state=RANDOM_STATE,
    ).reset_index(drop=True)

    balanced.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    print("Saved:", OUTPUT_PATH)
    print("Rows:", len(balanced))
    print()
    print(balanced["behaviour_label"].value_counts())
    print()
    print("Scenarios:", balanced["scenario"].nunique())


if __name__ == "__main__":
    main()
