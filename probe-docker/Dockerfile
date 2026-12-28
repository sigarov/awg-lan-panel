# Testumgebung für den HA-Host-Agenten – **nur Probe**, nicht für Produktion.
# Basis: Debian 12 (bookworm) mit Keepalived aus den Distributionsquellen.
# Digest und Keepalived-Version sind gepinnt (die Probe ist gegen 2.2.7
# validiert); beim Aktualisieren beide gemeinsam prüfen.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/repo

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      iproute2 \
      iputils-ping \
      keepalived=1:2.2.7-1+b2 \
      procps \
      python3 \
      python3-pytest \
      tcpdump \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /repo
