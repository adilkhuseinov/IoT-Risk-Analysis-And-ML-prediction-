#!/bin/sh
set -eu

# Two ephemeral clients on the isolated Docker bridge: normal HTTP requests
# and an explicitly scripted reconnaissance exercise. No host ports published.
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CAPTURE_NAME=${1:-}
case "$CAPTURE_NAME" in
    ''|*[!A-Za-z0-9_-]*) echo 'Usage: capture_dual_source_scenarios.sh CAPTURE_NAME' >&2; exit 1 ;;
esac
if [ "$(id -u)" -ne 0 ]; then
    echo 'Run as root for tcpdump and Docker' >&2
    exit 1
fi
BRIDGE=br-c155c2d636aa
BENIGN_IP=172.28.0.241
RECON_IP=172.28.0.240
BENIGN_NAME=iot-lab-benign-client
RECON_NAME=iot-lab-recon-client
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
check_profile iot-ssh-only 172.28.0.80
check_profile iot-http-https 172.28.0.90
check_profile iot-ftp-telnet 172.28.0.110
check_profile iot-dual-https 172.28.0.130
check_profile iot-dual-http 172.28.0.150
check_profile iot-ftp-webtls 172.28.0.180
if docker inspect "$BENIGN_NAME" >/dev/null 2>&1 || \
   docker inspect "$RECON_NAME" >/dev/null 2>&1; then
    echo 'An ephemeral lab client name is already in use' >&2
    exit 1
fi
if [ -e "$OUT_DIR" ]; then
    echo "Refusing to replace $OUT_DIR" >&2
    exit 1
fi
mkdir -p "$(dirname "$OUT_DIR")"
mkdir "$OUT_DIR"
capture_pid=
cleanup() {
    if [ -n "$capture_pid" ]; then
        kill -TERM "$capture_pid" 2>/dev/null || :
        wait "$capture_pid" 2>/dev/null || :
        capture_pid=
    fi
    docker rm -f "$BENIGN_NAME" "$RECON_NAME" >/dev/null 2>&1 || :
}
trap cleanup EXIT HUP INT TERM

docker run -d --rm --name "$BENIGN_NAME" --network iot-lab \
    --ip "$BENIGN_IP" alpine:3.20 sleep 120 >/dev/null
docker run -d --rm --name "$RECON_NAME" --network iot-lab \
    --ip "$RECON_IP" alpine:3.20 sleep 120 >/dev/null
check_profile "$BENIGN_NAME" "$BENIGN_IP"
check_profile "$RECON_NAME" "$RECON_IP"

tcpdump -U -i "$BRIDGE" -s 0 -w "$OUT_DIR/capture.pcap" \
    'tcp and (host 172.28.0.240 or host 172.28.0.241)' &
capture_pid=$!
sleep 2
kill -0 "$capture_pid"
started=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
printf 'source_ip,target_ip,target_port,request_utc,exit_code\n' > "$OUT_DIR/benign_requests.csv"
printf 'source_ip,target_ip,target_port,probe_utc,exit_code\n' > "$OUT_DIR/recon_probes.csv"

for round in 1 2 3 4 5 6; do
    while IFS=, read -r target port; do
        request_time=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
        result=0
        docker exec "$BENIGN_NAME" busybox wget -q -O /dev/null \
            "http://$target:$port/" || result=$?
        printf '%s,%s,%s,%s,%s\n' "$BENIGN_IP" "$target" "$port" \
            "$request_time" "$result" >> "$OUT_DIR/benign_requests.csv"
        if [ "$result" -ne 0 ]; then
            echo "Benign lab HTTP request failed: $target:$port" >&2
            exit 1
        fi
    done <<'TARGETS'
172.28.0.90,80
172.28.0.150,8080
172.28.0.180,80
TARGETS
    sleep 2
done

for target in 172.28.0.80 172.28.0.110 172.28.0.130; do
    for port in 21 22 23 80 443 8080 8443; do
        probe_time=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
        result=0
        docker exec "$RECON_NAME" busybox nc -z -w 1 "$target" "$port" \
            >/dev/null 2>&1 || result=$?
        printf '%s,%s,%s,%s,%s\n' "$RECON_IP" "$target" "$port" \
            "$probe_time" "$result" >> "$OUT_DIR/recon_probes.csv"
    done
done

finished=$(date -u '+%Y-%m-%dT%H:%M:%SZ')
sleep 3
cleanup
trap - EXIT HUP INT TERM
if [ "$(wc -c < "$OUT_DIR/capture.pcap")" -le 24 ]; then
    echo "No packets captured in $OUT_DIR" >&2
    exit 1
fi
printf 'scenario,source_role,source_ip,intent,started_utc,finished_utc,targets\n' \
    > "$OUT_DIR/manifest.csv"
printf 'benign_http,lab_client,%s,normal,%s,%s,%s\n' \
    "$BENIGN_IP" "$started" "$finished" '172.28.0.90;172.28.0.150;172.28.0.180' \
    >> "$OUT_DIR/manifest.csv"
printf 'recon_probe,emulated_probe_source,%s,controlled_recon,%s,%s,%s\n' \
    "$RECON_IP" "$started" "$finished" '172.28.0.80;172.28.0.110;172.28.0.130' \
    >> "$OUT_DIR/manifest.csv"
chown -R parallels:parallels "$OUT_DIR"
echo "Saved $(($(wc -l < "$OUT_DIR/benign_requests.csv") - 1)) normal requests and $(($(wc -l < "$OUT_DIR/recon_probes.csv") - 1)) controlled probes in $OUT_DIR"
