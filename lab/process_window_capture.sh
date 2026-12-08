#!/bin/sh
set -eu

# Convert one immutable lab PCAP to Zeek JSON and timestamped flow features.
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CAPTURE_NAME=${1:-}
case "$CAPTURE_NAME" in
    ''|*[!A-Za-z0-9_-]*) echo 'Usage: process_window_capture.sh CAPTURE_NAME' >&2; exit 1 ;;
esac
OUT_DIR="$ROOT/data/external/lab-captures/$CAPTURE_NAME"
if [ ! -s "$OUT_DIR/capture.pcap" ]; then
    echo "Missing PCAP: $OUT_DIR/capture.pcap" >&2
    exit 1
fi
if [ -e "$OUT_DIR/zeek" ] || [ -e "$OUT_DIR/ton_features_with_times.csv" ]; then
    echo "Refusing to replace existing conversion in $OUT_DIR" >&2
    exit 1
fi
mkdir "$OUT_DIR/zeek"
docker run --rm \
    -v "$OUT_DIR:/input:ro" \
    -v "$OUT_DIR/zeek:/work" \
    -w /work zeek/zeek:8.0.12-arm64 \
    zeek -C -r /input/capture.pcap LogAscii::use_json=T
if [ ! -s "$OUT_DIR/zeek/conn.log" ]; then
    echo "Zeek produced no connection log in $OUT_DIR" >&2
    exit 1
fi
PYTHONPATH="$ROOT" "$ROOT/.venv/bin/python" -m app.zeek_to_ton_features \
    --log-dir "$OUT_DIR/zeek" \
    --output "$OUT_DIR/ton_features_with_times.csv"
chown -R parallels:parallels "$OUT_DIR/zeek" "$OUT_DIR/ton_features_with_times.csv"
echo "Saved timestamped features for $CAPTURE_NAME"
