#!/bin/sh
set -eu

# Normal web requests to four fixed containers on the isolated iot-lab bridge.
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CAPTURE_NAME=${1:-}
case "$CAPTURE_NAME" in
    ''|*[!A-Za-z0-9_-]*) echo 'Usage: capture_benign_window_validation.sh CAPTURE_NAME' >&2; exit 1 ;;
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
check_profile iot-http-https 172.28.0.90
check_profile iot-ssh-https 172.28.0.120
check_profile iot-dual-https 172.28.0.130
check_profile iot-ssh-dualtls 172.28.0.200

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
printf 'profile,url,method,path,http_status\n' > "$OUT_DIR/requests.csv"

request() {
    profile=$1
    base=$2
    method=$3
    path=$4
    set -- --http1.1 --noproxy '*' --insecure --silent --show-error \
        --connect-timeout 3 --max-time 10 --output /dev/null \
        --write-out '%{http_code}'
    if [ "$method" = HEAD ]; then
        set -- "$@" --head
    fi
    code=$(curl "$@" "$base$path")
    case "$code" in
        200|404) ;;
        *) echo "Unexpected HTTP status $code for $base$path" >&2; exit 1 ;;
    esac
    printf '%s,%s,%s,%s,%s\n' "$profile" "$base" "$method" "$path" "$code" \
        >> "$OUT_DIR/requests.csv"
}

while IFS=, read -r profile base; do
    request "$profile" "$base" GET /
    request "$profile" "$base" HEAD /
    request "$profile" "$base" GET /missing
done <<'PROFILES'
http-https-http,http://172.28.0.90:80
http-https-tls,https://172.28.0.90:443
ssh-https,https://172.28.0.120:443
dual-https-443,https://172.28.0.130:443
dual-https-8443,https://172.28.0.130:8443
ssh-dualtls-443,https://172.28.0.200:443
ssh-dualtls-8443,https://172.28.0.200:8443
PROFILES

sleep 3
stop_capture
trap - EXIT HUP INT TERM
if [ "$(wc -c < "$OUT_DIR/capture.pcap")" -le 24 ]; then
    echo "No packets captured in $OUT_DIR" >&2
    exit 1
fi
chown -R parallels:parallels "$OUT_DIR"
echo "Saved $(($(wc -l < "$OUT_DIR/requests.csv") - 1)) benign requests in $OUT_DIR"
