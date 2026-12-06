#!/bin/sh
set -eu

LAB_IMAGE=iot-risk-lab:stage1
LAB_NETWORK=iot-lab
LAB_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

docker network inspect "$LAB_NETWORK" >/dev/null
docker build -t "$LAB_IMAGE" "$LAB_DIR"

create_profile() {
    name=$1
    address=$2
    shift 2

    if docker container inspect "$name" >/dev/null 2>&1; then
        echo "Already exists: $name"
        return
    fi

    docker run -d \
        --name "$name" \
        --network "$LAB_NETWORK" \
        --ip "$address" \
        --restart unless-stopped \
        "$@" \
        "$LAB_IMAGE"
    echo "Created $name at $address"
}

create_profile iot-ssh-only    172.28.0.80  -e LAB_SSH=1
create_profile iot-http-https  172.28.0.90  -e LAB_HTTP=1 -e LAB_HTTPS=1
create_profile iot-ftp-http    172.28.0.100 -e LAB_FTP=1 -e LAB_HTTP=1
create_profile iot-ftp-telnet  172.28.0.110 -e LAB_FTP=1 -e LAB_TELNET=1
create_profile iot-ssh-https   172.28.0.120 -e LAB_SSH=1 -e LAB_HTTPS=1
create_profile iot-dual-https  172.28.0.130 -e LAB_HTTPS=1 -e LAB_HTTPS_EXTRA=1
create_profile iot-ssh-http    172.28.0.140 -e LAB_SSH=1 -e LAB_HTTP=1
create_profile iot-dual-http   172.28.0.150 -e LAB_HTTP=1 -e LAB_HTTP_EXTRA=1
create_profile iot-ftp-https   172.28.0.160 -e LAB_FTP=1 -e LAB_HTTPS=1
create_profile iot-ssh-telnet  172.28.0.170 -e LAB_SSH=1 -e LAB_TELNET=1
create_profile iot-ftp-webtls  172.28.0.180 -e LAB_FTP=1 -e LAB_HTTP=1 -e LAB_HTTPS=1
create_profile iot-ftp-webtel  172.28.0.190 -e LAB_FTP=1 -e LAB_HTTP=1 -e LAB_TELNET=1
create_profile iot-ssh-dualtls 172.28.0.200 -e LAB_SSH=1 -e LAB_HTTPS=1 -e LAB_HTTPS_EXTRA=1
