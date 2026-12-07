#!/bin/sh
set -eu

LAB_IMAGE=iot-risk-lab:secure-mqtt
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

create_profile iot-mqtts-only       172.28.0.210 -e LAB_MQTTS=1
create_profile iot-https-mqtts      172.28.0.220 -e LAB_HTTPS=1 -e LAB_MQTTS=1
create_profile iot-dualhttps-mqtts  172.28.0.230 -e LAB_HTTPS=1 -e LAB_HTTPS_EXTRA=1 -e LAB_MQTTS=1
