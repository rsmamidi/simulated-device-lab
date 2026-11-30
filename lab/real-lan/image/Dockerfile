# HNS Device Lab - slim device image (replaces the 820 MB kathara/base for real-LAN mode).
# Contains only what the device startup files use.
FROM debian:bookworm-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      isc-dhcp-client iproute2 python3 procps openssh-server iputils-ping \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/* \
 && mkdir -p /run/sshd /var/lib/dhcp
CMD ["sleep", "infinity"]
