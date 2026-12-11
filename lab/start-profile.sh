#!/bin/sh
set -eu

LAB_HTTP=${LAB_HTTP:-0}
LAB_HTTP_EXTRA=${LAB_HTTP_EXTRA:-0}
LAB_HTTPS=${LAB_HTTPS:-0}
LAB_HTTPS_EXTRA=${LAB_HTTPS_EXTRA:-0}
LAB_SSH=${LAB_SSH:-0}
LAB_FTP=${LAB_FTP:-0}
LAB_TELNET=${LAB_TELNET:-0}
LAB_MQTTS=${LAB_MQTTS:-0}
LAB_HTTP_BIND_IP=${LAB_HTTP_BIND_IP:-}
LAB_HTTPS_BIND_IP=${LAB_HTTPS_BIND_IP:-}
LAB_HTTPS_EXTRA_BIND_IP=${LAB_HTTPS_EXTRA_BIND_IP:-}
LAB_SSH_BIND_IP=${LAB_SSH_BIND_IP:-}
LAB_FTP_BIND_IP=${LAB_FTP_BIND_IP:-}
LAB_MQTTS_BIND_IP=${LAB_MQTTS_BIND_IP:-}
LAB_MQTTS_PASSWORD=${LAB_MQTTS_PASSWORD:-}

mkdir -p /run/nginx /srv/ftp /var/empty /etc/dropbear
printf 'Authorised IoT lab FTP endpoint\n' > /srv/ftp/readme.txt

pids=

if [ "$LAB_HTTP" = 1 ] || [ "$LAB_HTTPS" = 1 ]; then
    : > /etc/nginx/conf.d/default.conf

    if [ "$LAB_HTTP" = 1 ]; then
        http_listener=80
        if [ -n "$LAB_HTTP_BIND_IP" ]; then
            http_listener="$LAB_HTTP_BIND_IP:80"
        fi
        {
            printf 'server {\n    listen %s;\n' "$http_listener"
            if [ "$LAB_HTTP_EXTRA" = 1 ]; then
                printf '    listen 8080;\n'
            fi
            printf '%s\n' \
                '    server_name _;' \
                '    location / { root /usr/share/nginx/html; index index.html; }' \
                '}'
        } >> /etc/nginx/conf.d/default.conf
    fi

    if [ "$LAB_HTTPS" = 1 ]; then
        openssl req -x509 -nodes -newkey rsa:2048 -days 30 \
            -keyout /etc/nginx/lab.key -out /etc/nginx/lab.crt \
            -subj '/CN=iot-lab' >/dev/null 2>&1

        https_listener=443
        https_extra_listener=8443
        if [ -n "$LAB_HTTPS_BIND_IP" ]; then
            https_listener="$LAB_HTTPS_BIND_IP:443"
        fi
        if [ -n "$LAB_HTTPS_EXTRA_BIND_IP" ]; then
            https_extra_listener="$LAB_HTTPS_EXTRA_BIND_IP:8443"
        fi
        {
            printf 'server {\n    listen %s ssl;\n' "$https_listener"
            if [ "$LAB_HTTPS_EXTRA" = 1 ]; then
                printf '    listen %s ssl;\n' "$https_extra_listener"
            fi
            printf '%s\n' \
                '    server_name _;' \
                '    ssl_certificate /etc/nginx/lab.crt;' \
                '    ssl_certificate_key /etc/nginx/lab.key;' \
                '    location / { root /usr/share/nginx/html; index index.html; }' \
                '}'
        } >> /etc/nginx/conf.d/default.conf
    fi

    nginx -t
    nginx -g 'daemon off;' &
    pids="$pids $!"
fi

if [ "$LAB_SSH" = 1 ]; then
    ssh_listener=22
    if [ -n "$LAB_SSH_BIND_IP" ]; then
        ssh_listener="$LAB_SSH_BIND_IP:22"
    fi
    dropbear -R -F -E -p "$ssh_listener" &
    pids="$pids $!"
fi

if [ "$LAB_FTP" = 1 ]; then
    cat > /etc/vsftpd/vsftpd.conf <<'EOF'
listen=YES
listen_ipv6=NO
background=NO
anonymous_enable=YES
local_enable=NO
write_enable=NO
no_anon_password=YES
anon_root=/srv/ftp
secure_chroot_dir=/var/empty
EOF
    if [ -n "$LAB_FTP_BIND_IP" ]; then
        printf 'listen_address=%s\n' "$LAB_FTP_BIND_IP" \
            >> /etc/vsftpd/vsftpd.conf
    fi
    /usr/sbin/vsftpd /etc/vsftpd/vsftpd.conf &
    pids="$pids $!"
fi

if [ "$LAB_TELNET" = 1 ]; then
    busybox-extras telnetd -F -p 23 &
    pids="$pids $!"
fi

if [ "$LAB_MQTTS" = 1 ]; then
    mkdir -p /etc/mosquitto/lab
    openssl req -x509 -nodes -newkey rsa:2048 -days 30 \
        -keyout /etc/mosquitto/lab/server.key \
        -out /etc/mosquitto/lab/server.crt \
        -subj '/CN=mqtts.iot-lab' \
        -addext 'subjectAltName=DNS:mqtts.iot-lab' >/dev/null 2>&1

    lab_password=$LAB_MQTTS_PASSWORD
    if [ -z "$lab_password" ]; then
        lab_password=$(openssl rand -hex 24)
    fi
    if [ -e /etc/mosquitto/lab/passwd ]; then
        mosquitto_passwd -b /etc/mosquitto/lab/passwd lab-device "$lab_password"
    else
        mosquitto_passwd -b -c /etc/mosquitto/lab/passwd lab-device "$lab_password"
    fi
    unset lab_password
    chown mosquitto:mosquitto /etc/mosquitto/lab/*
    chmod 600 /etc/mosquitto/lab/server.key /etc/mosquitto/lab/passwd

    if [ -n "$LAB_MQTTS_BIND_IP" ]; then
        printf 'listener 8883 %s\n' "$LAB_MQTTS_BIND_IP" \
            > /etc/mosquitto/lab.conf
    else
        printf 'listener 8883\n' > /etc/mosquitto/lab.conf
    fi
    cat >> /etc/mosquitto/lab.conf <<'EOF'
protocol mqtt
allow_anonymous false
password_file /etc/mosquitto/lab/passwd
certfile /etc/mosquitto/lab/server.crt
keyfile /etc/mosquitto/lab/server.key
log_dest stdout
EOF
    mosquitto -c /etc/mosquitto/lab.conf &
    pids="$pids $!"
fi

if [ -z "$pids" ]; then
    echo 'No lab services enabled.' >&2
    exit 1
fi

trap 'kill $pids 2>/dev/null || true' INT TERM
wait $pids
