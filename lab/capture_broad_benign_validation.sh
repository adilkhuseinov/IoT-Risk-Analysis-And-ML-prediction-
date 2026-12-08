#!/bin/sh
set -eu

# Nine distinct HTTPS lab profiles make a benign control for the horizontal
# recon indicator (eight targets on one port). No host ports are published.
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CAPTURE_NAME=${1:-}
case "$CAPTURE_NAME" in
    ''|*[!A-Za-z0-9_-]*) echo 'Usage: capture_broad_benign_validation.sh CAPTURE_NAME' >&2; exit 1 ;;
esac
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run as root for tcpdump' >&2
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
while IFS=, read -r profile ip; do
    check_profile "$profile" "$ip"
done <<'PROFILES'
iot-low-real-https,172.28.0.70
iot-http-https,172.28.0.90
iot-ssh-https,172.28.0.120
iot-dual-https,172.28.0.130
iot-ftp-https,172.28.0.160
iot-ftp-webtls,172.28.0.180
iot-ssh-dualtls,172.28.0.200
iot-https-mqtts,172.28.0.220
iot-dualhttps-mqtts,172.28.0.230
PROFILES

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
printf 'container_name,ip_address,request_utc,method,path,http_status\n' > "$OUT_DIR/requests.csv"

while IFS=, read -r profile ip; do
    for path in / /health /missing; do
        request_time=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
        code=$(curl --http1.1 --noproxy '*' --insecure --silent --show-error \
            --connect-timeout 3 --max-time 10 --output /dev/null \
            --write-out '%{http_code}' "https://$ip$path")
        case "$code" in
            200|404) ;;
            *) echo "Unexpected HTTP status $code for https://$ip$path" >&2; exit 1 ;;
        esac
        printf '%s,%s,%s,GET,%s,%s\n' "$profile" "$ip" "$request_time" "$path" "$code" \
            >> "$OUT_DIR/requests.csv"
    done
done <<'PROFILES'
iot-low-real-https,172.28.0.70
iot-http-https,172.28.0.90
iot-ssh-https,172.28.0.120
iot-dual-https,172.28.0.130
iot-ftp-https,172.28.0.160
iot-ftp-webtls,172.28.0.180
iot-ssh-dualtls,172.28.0.200
iot-https-mqtts,172.28.0.220
iot-dualhttps-mqtts,172.28.0.230
PROFILES

finished=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
sleep 3
stop_capture
trap - EXIT HUP INT TERM
if [ "$(wc -c < "$OUT_DIR/capture.pcap")" -le 24 ]; then
    echo "No packets captured in $OUT_DIR" >&2
    exit 1
fi
printf 'scenario,intent,started_utc,finished_utc,bridge,filter\n' > "$OUT_DIR/manifest.csv"
printf 'broad_https_benign,authorized,%s,%s,%s,%s\n' \
    "$started" "$finished" "$BRIDGE" 'tcp and host 172.28.0.1' \
    >> "$OUT_DIR/manifest.csv"
chown -R parallels:parallels "$OUT_DIR"
echo "Saved $(($(wc -l < "$OUT_DIR/requests.csv") - 1)) benign requests in $OUT_DIR"
