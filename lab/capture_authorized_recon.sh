#!/bin/sh
set -eu

# Captures an authorised SYN scan of three containers on the isolated iot-lab.
# Run as root on the Ubuntu Docker host; output paths are exclusive.
SCRIPT_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ROOT=${LAB_PROJECT_ROOT:-$SCRIPT_ROOT}
CAPTURE_NAME=${1:-zeek-authorized-nmap}
case "$CAPTURE_NAME" in
    ''|*[!A-Za-z0-9_-]*) echo "Invalid capture name" >&2; exit 1 ;;
esac
OUT_DIR="$ROOT/data/external/lab-captures/$CAPTURE_NAME"
BRIDGE=br-c155c2d636aa

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root to capture on $BRIDGE" >&2
    exit 1
fi
ip link show "$BRIDGE" >/dev/null
for container in iot-http-https iot-ftp-http iot-dual-http; do
    if [ "$(docker inspect -f '{{.State.Running}}' "$container")" != true ]; then
        echo "Lab profile is not running: $container" >&2
        exit 1
    fi
done
mkdir -p "$(dirname "$OUT_DIR")"
mkdir "$OUT_DIR"

capture_pid=
stop_capture() {
    if [ -n "$capture_pid" ]; then
        kill -TERM "$capture_pid" 2>/dev/null || :
        wait "$capture_pid" 2>/dev/null || :
        capture_pid=
    fi
}
trap stop_capture EXIT HUP INT TERM

tcpdump -U -i "$BRIDGE" -s 0 -w "$OUT_DIR/capture.pcap" \
    'tcp and (host 172.28.0.90 or host 172.28.0.100 or host 172.28.0.150)' &
capture_pid=$!
sleep 2
kill -0 "$capture_pid"

started=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
nmap -sS -Pn -n --max-retries 1 \
    -p 21,22,23,80,443,8080,8443 \
    -oX "$OUT_DIR/nmap.xml" \
    172.28.0.90 172.28.0.100 172.28.0.150
finished=$(date -u '+%Y-%m-%dT%H:%M:%SZ')

sleep 3
stop_capture
trap - EXIT HUP INT TERM
if [ "$(wc -c < "$OUT_DIR/capture.pcap")" -le 24 ]; then
    echo "Capture has no packets; inspect $OUT_DIR before retrying" >&2
    exit 1
fi
printf 'scenario,intent,started_utc,finished_utc,targets,ports\n' > "$OUT_DIR/manifest.csv"
printf '%s,%s,%s,%s,%s,%s\n' \
    authorized_syn_scan authorized "$started" "$finished" \
    '172.28.0.90;172.28.0.100;172.28.0.150' \
    '21;22;23;80;443;8080;8443' >> "$OUT_DIR/manifest.csv"
chown -R parallels:parallels "$OUT_DIR"
echo "Saved authorised scan capture in $OUT_DIR"
