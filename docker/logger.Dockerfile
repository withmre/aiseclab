# AISecLab: Passive Network Logger
# Lightweight tshark-based capture on the isolated lab network

FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    tshark \
    procps \
    libcap2-bin \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Allow non-root users to capture packets via capabilities
RUN setcap cap_net_raw,cap_net_admin=ep /usr/bin/dumpcap

# Create a non-root user at UID 1000 so bind-mounted pcap files stay readable
# by the DefenseStack JA4 scanner, which runs as the matching host user.
RUN groupadd -g 1000 logger \
    && useradd -u 1000 -g logger -m logger \
    && mkdir -p /data \
    && chown logger:logger /data

USER logger

# Capture all traffic on eth0 and write rotating pcap
# Rotation: 100 MB files, max 10 files (ring buffer)
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ps -C tshark -o pid= | grep -q '[0-9]' || exit 1

CMD ["tshark", "-i", "eth0", "-b", "filesize:102400", "-b", "files:10", "-w", "/data/capture.pcap"]
