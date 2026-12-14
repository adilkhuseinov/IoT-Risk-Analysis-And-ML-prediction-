"""Create a consistent SQLite backup without replacing an existing file."""

import argparse
import sqlite3
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("backup", type=Path)
    args = parser.parse_args()
    if not args.source.is_file():
        raise FileNotFoundError(args.source)
    if args.backup.exists():
        raise FileExistsError(args.backup)
    args.backup.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(args.source) as source, sqlite3.connect(args.backup) as backup:
        source.backup(backup)
    print(f"Backup: {args.backup}")


if __name__ == "__main__":
    main()
