#!/bin/sh
set -eu

# A deliberately slow, authorised three-port SYN probe of one lab profile.
# Each probe is spaced so all three cannot fall in one 60-second UTC window.
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CAPTURE_NAME=${1:-}
case "$CAPTURE_NAME" in
    ''|*[!A-Za-z0-9_-]*) echo 'Usage: capture_slow_recon_validation.sh CAPTURE_NAME' >&2; exit 1 ;;
esac
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run as root for tcpdump and Nmap SYN scanning' >&2
    exit 1
fi
BRIDGE=br-c155c2d636aa
TARGET=172.28.0.80
OUT_DIR="$ROOT/data/external/lab-captures/$CAPTURE_NAME"
ip link show "$BRIDGE" >/dev/null
docker network inspect iot-lab >/dev/null
running=$(docker inspect -f '{{.State.Running}}' iot-ssh-only)
address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' iot-ssh-only)
if [ "$running" != true ] || [ "$address" != "$TARGET" ]; then
    echo "Lab SSH profile not ready (running=$running, ip=$address)" >&2
    exit 1
fi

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
    'tcp and host 172.28.0.1' &
capture_pid=$!
sleep 2
kill -0 "$capture_pid"
started=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
printf 'port,probe_started_utc,probe_finished_utc,target,intent\n' > "$OUT_DIR/probes.csv"

for port in 21 22 23; do
    probe_started=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    nmap -sS -Pn -n --max-retries 1 -p "$port" \
        -oX "$OUT_DIR/nmap-$port.xml" "$TARGET"
    probe_finished=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
    printf '%s,%s,%s,%s,authorized\n' \
        "$port" "$probe_started" "$probe_finished" "$TARGET" \
        >> "$OUT_DIR/probes.csv"
    if [ "$port" != 23 ]; then
        sleep 35
    fi
done

finished=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
sleep 3
stop_capture
trap - EXIT HUP INT TERM
if [ "$(wc -c < "$OUT_DIR/capture.pcap")" -le 24 ]; then
    echo "No packets captured in $OUT_DIR" >&2
    exit 1
fi
printf 'scenario,intent,started_utc,finished_utc,target,ports\n' > "$OUT_DIR/manifest.csv"
printf 'slow_vertical_recon,authorized,%s,%s,%s,21;22;23\n' \
    "$started" "$finished" "$TARGET" >> "$OUT_DIR/manifest.csv"
chown -R parallels:parallels "$OUT_DIR"
echo "Saved slow authorised scan in $OUT_DIR"
