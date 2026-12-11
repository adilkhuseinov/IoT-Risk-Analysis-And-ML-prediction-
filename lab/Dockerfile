FROM nginx:alpine

RUN apk add --no-cache busybox-extras dropbear mosquitto mosquitto-clients openssl vsftpd

COPY start-profile.sh /usr/local/bin/start-profile
RUN chmod 755 /usr/local/bin/start-profile

ENTRYPOINT ["/usr/local/bin/start-profile"]
