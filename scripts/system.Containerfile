FROM debian:13
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends systemd-sysv && rm -rf /var/lib/apt/lists/*
RUN systemctl mask serial-getty@ttyS0.service && truncate -s 0 /etc/machine-id
