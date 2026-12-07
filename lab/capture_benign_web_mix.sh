#!/bin/sh
set -eu

# Run on the isolated Ubuntu Docker host with root privileges for tcpdump.
# The output directory is exclusive: an earlier capture is never replaced.
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CAPTURE_NAME=${1:-zeek-benign-web-mix}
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
    'net 172.28.0.0/24 and tcp and (port 80 or port 443 or port 8080 or port 8443)' &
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
http-only,http://172.28.0.10:80
http-https-http,http://172.28.0.90:80
ftp-http,http://172.28.0.100:80
ssh-http,http://172.28.0.140:80
dual-http-80,http://172.28.0.150:80
dual-http-8080,http://172.28.0.150:8080
https-only,https://172.28.0.70:443
http-https-tls,https://172.28.0.90:443
ssh-https,https://172.28.0.120:443
dual-https-443,https://172.28.0.130:443
dual-https-8443,https://172.28.0.130:8443
https-mqtts,https://172.28.0.220:443
PROFILES

sleep 3
stop_capture
trap - EXIT HUP INT TERM
if [ "$(wc -c < "$OUT_DIR/capture.pcap")" -le 24 ]; then
    echo "Capture has no packets; inspect $OUT_DIR before retrying" >&2
    exit 1
fi
chown -R parallels:parallels "$OUT_DIR"
echo "Captured $(($(wc -l < "$OUT_DIR/requests.csv") - 1)) benign requests in $OUT_DIR"
