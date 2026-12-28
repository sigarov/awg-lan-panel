# syntax=docker/dockerfile:1

# ---- amneziawg-go aus offiziellem Quellcode ----
# Für amneziawg-go gibt es kein offizielles Binary-Release; es wird aus dem
# Tag des amnezia-vpn/amneziawg-go-Repos gebaut. Tag, SHA256 des Quell-
# Tarballs und der Go-Builder sind gepinnt. AmneziaWG 3.1 passt zum
# Protokollstand des awg-routers (bis 3.1).
FROM golang:1.25-bookworm@sha256:3b4a11519ad929d1e1d261a12cff056f0c85b735253d7d861346b9c6f8b36437 AS awg-go-build
RUN curl -fsSL -o /tmp/awg-go.tar.gz \
        https://github.com/amnezia-vpn/amneziawg-go/archive/refs/tags/v3.1.20261221.tar.gz \
    && echo "f1cb0948926af76ba7883899d36dc43bb263e5ee37660b25e6270b2fc1a2bfed  /tmp/awg-go.tar.gz" | sha256sum -c - \
    && mkdir -p /src && tar -xzf /tmp/awg-go.tar.gz -C /src --strip-components=1 \
    && cd /src && go build -v -o amneziawg-go .

# Ubuntu 26.04 passt zum Zielhost und liefert die AmneziaWG-Tools aus dem PPA.
# Basis-Image und PPA-Paket sind gepinnt (Digest = Multi-Arch-Index vom
# 2026-12-28; Version aus ppa:amnezia/ppa, Suite resolute). Beim Aktualisieren
# beide Pins gemeinsam prüfen.
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

# iproute2: ip rule/route/neigh; iptables: NAT/FORWARD/MSS + Zähler;
# conntrack: gezieltes Zurücksetzen der Verbindungen eines Geräts;
# amneziawg-tools: awg-quick/awg zum Aufbau des Client-Tunnels.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        python3 python3-venv python3-pip iproute2 iptables conntrack ca-certificates tzdata \
        software-properties-common \
    && add-apt-repository -y ppa:amnezia/ppa \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        amneziawg-tools=1.0.20210914-0~202609140833+ee0f0a9~ubuntu26.04.1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Python-Abhängigkeiten in ein venv statt als root ins System-Python.
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py ./
# Gemeinsame HA-Modelle und der IPC-Client für die Panel-Anbindung.
COPY ha/ ./ha/

# Userspace-Fallback für Hosts ohne amneziawg-Kernelmodul (z. B. Unraid).
COPY --from=awg-go-build /src/amneziawg-go /usr/local/bin/amneziawg-go

EXPOSE 8080

# Der Healthcheck nutzt denselben Port wie das Panel (PANEL_PORT, Standard 8080).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python3", "-c", "import os, urllib.request; port = os.environ.get('PANEL_PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=3).close()"]

CMD ["python3", "/app/app.py"]
