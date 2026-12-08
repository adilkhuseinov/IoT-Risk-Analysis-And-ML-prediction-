#!/bin/sh
set -eu

# Fixed-target, authorised SYN scans on the isolated iot-lab Docker bridge.
# Run as root on the Ubuntu host. Each capture directory is created once.
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
SCENARIO=${1:-}
CAPTURE_NAME=${2:-}
case "$SCENARIO" in
    vertical|horizontal) ;;
    *) echo 'Usage: capture_recon_window_validation.sh vertical|horizontal CAPTURE_NAME' >&2; exit 1 ;;
esac
case "$CAPTURE_NAME" in
    ''|*[!A-Za-z0-9_-]*) echo 'Invalid capture name' >&2; exit 1 ;;
esac
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run as root for tcpdump and Nmap SYN scanning' >&2
    exit 1
fi
BRIDGE=br-c155c2d636aa
OUT_DIR="$ROOT/data/external/lab-captures/$CAPTURE_NAME"
ip link show "$BRIDGE" >/dev/null
docker network inspect iot-lab >/dev/null

check_profile() {
    name=$1
    expected_ip=$2
    running=$(docker inspect -f '{{.State.Running}}' "$name")
    address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name")
    if [ "$running" != true ] || [ "$address" != "$expected_ip" ]; then
        echo "Lab profile not ready: $name (running=$running, ip=$address)" >&2
        exit 1
    fi
}

if [ "$SCENARIO" = vertical ]; then
    check_profile iot-ssh-only 172.28.0.80
    check_profile iot-ftp-telnet 172.28.0.110
    check_profile iot-dual-https 172.28.0.130
    PORTS=21,22,23,80,443,8080,8443
    TARGETS='172.28.0.80 172.28.0.110 172.28.0.130'
    TARGETS_MANIFEST='172.28.0.80;172.28.0.110;172.28.0.130'
else
    check_profile iot-ssh-only 172.28.0.80
    check_profile iot-http-https 172.28.0.90
    check_profile iot-ftp-http 172.28.0.100
    check_profile iot-ftp-telnet 172.28.0.110
    check_profile iot-ssh-https 172.28.0.120
    check_profile iot-dual-https 172.28.0.130
    check_profile iot-ssh-http 172.28.0.140
    check_profile iot-dual-http 172.28.0.150
    check_profile iot-ftp-https 172.28.0.160
    check_profile iot-ssh-telnet 172.28.0.170
    check_profile iot-ftp-webtls 172.28.0.180
    check_profile iot-ftp-webtel 172.28.0.190
    check_profile iot-ssh-dualtls 172.28.0.200
    PORTS=80
    TARGETS='172.28.0.80 172.28.0.90 172.28.0.100 172.28.0.110 172.28.0.120 172.28.0.130 172.28.0.140 172.28.0.150 172.28.0.160 172.28.0.170 172.28.0.180 172.28.0.190 172.28.0.200'
    TARGETS_MANIFEST='172.28.0.80;172.28.0.90;172.28.0.100;172.28.0.110;172.28.0.120;172.28.0.130;172.28.0.140;172.28.0.150;172.28.0.160;172.28.0.170;172.28.0.180;172.28.0.190;172.28.0.200'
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
# TARGETS is a fixed list above; intentional word splitting supplies Nmap hosts.
# shellcheck disable=SC2086
nmap -sS -Pn -n --max-retries 1 -p "$PORTS" -oX "$OUT_DIR/nmap.xml" $TARGETS
finished=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
sleep 3
stop_capture
trap - EXIT HUP INT TERM
if [ "$(wc -c < "$OUT_DIR/capture.pcap")" -le 24 ]; then
    echo "No packets captured in $OUT_DIR" >&2
    exit 1
fi
printf 'scenario,intent,started_utc,finished_utc,targets,ports\n' > "$OUT_DIR/manifest.csv"
printf '%s,%s,%s,%s,%s,%s\n' \
    "$SCENARIO" authorized "$started" "$finished" \
    "$TARGETS_MANIFEST" "$(printf '%s' "$PORTS" | tr ',' ';')" >> "$OUT_DIR/manifest.csv"
chown -R parallels:parallels "$OUT_DIR"
echo "Saved $SCENARIO lab capture in $OUT_DIR"
