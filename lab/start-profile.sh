#!/bin/sh
set -eu

LAB_HTTP=${LAB_HTTP:-0}
LAB_HTTP_EXTRA=${LAB_HTTP_EXTRA:-0}
LAB_HTTPS=${LAB_HTTPS:-0}
LAB_HTTPS_EXTRA=${LAB_HTTPS_EXTRA:-0}
LAB_SSH=${LAB_SSH:-0}
LAB_FTP=${LAB_FTP:-0}
LAB_TELNET=${LAB_TELNET:-0}

mkdir -p /run/nginx /srv/ftp /var/empty /etc/dropbear
printf 'Authorised IoT lab FTP endpoint\n' > /srv/ftp/readme.txt

pids=

if [ "$LAB_HTTP" = 1 ] || [ "$LAB_HTTPS" = 1 ]; then
    : > /etc/nginx/conf.d/default.conf

    if [ "$LAB_HTTP" = 1 ]; then
        {
            printf 'server {\n    listen 80;\n'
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

        {
            printf 'server {\n    listen 443 ssl;\n'
            if [ "$LAB_HTTPS_EXTRA" = 1 ]; then
                printf '    listen 8443 ssl;\n'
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
    dropbear -R -F -E -p 22 &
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
    /usr/sbin/vsftpd /etc/vsftpd/vsftpd.conf &
    pids="$pids $!"
fi

if [ "$LAB_TELNET" = 1 ]; then
    busybox-extras telnetd -F -p 23 &
    pids="$pids $!"
fi

if [ -z "$pids" ]; then
    echo 'No lab services enabled.' >&2
    exit 1
fi

trap 'kill $pids 2>/dev/null || true' INT TERM
wait $pids
