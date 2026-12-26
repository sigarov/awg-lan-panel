# Testumgebung für den HA-Host-Agenten – **nur Probe**, nicht für Produktion.
# Basis: Debian 12 (bookworm) mit Keepalived aus den Distributionsquellen.
FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/repo

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      iproute2 \
      iputils-ping \
      keepalived \
      procps \
      python3 \
      python3-pytest \
      tcpdump \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /repo
