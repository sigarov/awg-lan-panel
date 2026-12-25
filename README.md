[![CI](https://github.com/sigarov/awg-lan-panel/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/sigarov/awg-lan-panel/actions/workflows/tests.yml)
# AWG LAN Panel

**Version 2.1.2** · [Source code](https://github.com/sigarov/awg-lan-panel) · [Deutsch](README.de.md) · [Changelog](CHANGELOG.md) · [Docker Hub](https://hub.docker.com/r/sigarov/awg-lan-panel)

A small, self-hosted web panel that routes **selected LAN devices** through an
**AmneziaWG client tunnel** on a Linux host. You choose devices by IPv4 address
in the browser; the devices themselves need no WireGuard app and no key — only
the host as their default gateway.

The panel is the AmneziaWG **client** for an `awg-router` peer. You paste or
upload that client's `.conf` file in the web UI and the panel brings up the
`awglan` interface, monitors live traffic and shows per-device usage.

```
LAN device ──gateway──▶ Ubuntu host (panel + awglan client) ──▶ awg-router ──▶ Internet
```

> **Real Linux host required.** The panel uses `network_mode: host` and
> `NET_ADMIN` to create an AmneziaWG interface and manage routing, firewall
> accounting and NAT on the host. It cannot do this inside Docker Desktop on
> Windows or macOS. The host needs the `amneziawg` kernel module and a working
> `awg-router` client configuration for this panel (e.g. a client named
> “Ubuntu GW”).

## Docker image

The published image is **[sigarov/awg-lan-panel](https://hub.docker.com/r/sigarov/awg-lan-panel)**:

```bash
docker pull sigarov/awg-lan-panel:2.1.2   # pinned
# or
docker pull sigarov/awg-lan-panel:latest
```

- `linux/amd64`
- Based on Ubuntu 26.04; includes `amneziawg-tools` 3.1 (`awg`, `awg-quick`),
  `iproute2`, `iptables`, `conntrack`, Python 3.14, Flask and Waitress
- Current digest: `sha256:cfc829d3b1348b2f038fcc718d0a951c5cf511e953ffe27c20f55fdab0b49ac0`
- `2.1.2` is pinned; `latest` currently points to the same image
- Older tags `1.0.0`–`1.0.3` remain available, unchanged

## Features

- **Tunnel setup in the browser** — paste the complete client `.conf` or upload
  the file under **Einstellungen → Tunnel / AWG Router**. No key material in
  `docker-compose.yml`, `.env` or the image.
- **AmneziaWG 3.1 fields preserved** (`Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4`,
  `I1`, `HeaderProtectionKey`, `ContentPaddingAddition`, …). Unsafe `awg-quick`
  hooks (`PostUp`, `PreUp`, `SaveConfig`) and `DNS` are dropped; `Table = off`
  is enforced because the panel owns routing.
- **Safe storage and rollback** — `.conf` is stored with mode `0600` in the
  data volume and never shown again in full. A failed replacement restores the
  previous working configuration.
- **Per-device traffic totals** — today, 7 days, 30 days and all-time, with
  separate download/upload values. SQLite daily buckets survive restarts; a
  persistent counter baseline prevents double counting after a restart.
- **Live speed per device** — ↓ download / ↑ upload in Mbit/s, sampled every
  ~2 seconds via `/api/speed` and updated without a page reload.
- **LAN bypass** — the local subnet stays reachable directly; Internet traffic
  continues through the tunnel.
- **Login and settings** — session login with hashed passwords and CSRF
  protection. First start: `admin` / `admin`; username/password can be changed
  in the settings. No forced password change.
- **Per-device client configuration page** — shows the IPv4 address, subnet
  mask, gateway (host), DNS suggestion and IPv6 note.
- **Self-healing rules** — every 30 seconds `ip_forward`, NAT rules, `ip rule`s,
  table routes and the accounting chain are checked and repaired if needed.
  “Reparieren” resets a device's conntrack entries and reapplies rules.
- **Two-step remove** — the first click only shows a warning; only “Ja,
  entfernen” removes the device.
- Hardened container: read-only root filesystem, `cap_drop: ALL` plus only
  `NET_ADMIN`, `no-new-privileges`, tmpfs `/tmp` and `/run`, Docker healthcheck.

## Requirements

1. A real Linux host (tested on Ubuntu 26.04) with Docker Engine and Compose v2.
2. Loaded `amneziawg` kernel module and a client configuration created in
   `awg-router` for this panel.
3. IPv4 forwarding enabled on the host:
   ```bash
   sudo sysctl -w net.ipv4.ip_forward=1
   ```
4. Devices using the host as their **gateway**. Their DNS should be a public
   resolver such as `1.1.1.1` / `9.9.9.9`, **not** the local router, otherwise
   DNS can fail or bypass the tunnel.
5. IPv6 disabled on the router (the panel routes IPv4 only), or IPv6 handled
   separately.

## Quick start

The repository includes a ready-to-use `compose.yaml` and `.env.example`. On
the Ubuntu host, from the project directory:

```bash
cp .env.example .env          # optional: adapt LAN_DEV, LAN_CIDR, ...
mkdir -p config
sudo chown 0:0 config         # container root must be able to write (cap_drop: ALL)
docker compose pull
docker compose up -d
```

Alternatively, use this standalone `compose.yaml` with the published image:

```yaml
services:
  awg-lan-panel:
    image: sigarov/awg-lan-panel:2.1.2
    container_name: awg-lan-panel
    restart: unless-stopped
    init: true
    network_mode: host
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp:size=16m,mode=1777
      - /run:size=1m,mode=755
    environment:
      AWG_DEV: awglan
      LAN_DEV: enp1s0
      LAN_CIDR: 192.168.10.0/24
      AWG_LIST: /config/clients.list
      PANEL_DATA: /config
      PANEL_TUNNEL_CONF: /config/awglan.conf
      CLIENT_DNS: 1.1.1.1, 9.9.9.9
    volumes:
      - ./config:/config
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
```

After saving this as `compose.yaml` in an empty directory, run the `mkdir`,
`chown`, `docker compose pull` and `docker compose up -d` commands shown above.

Open `http://<host-ip>:8080` and sign in with `admin` / `admin`. Change the
password in **Einstellungen**. Under **Einstellungen → Tunnel / AWG Router**,
paste the `.conf` of the `awg-router` client created for this panel or upload
the file, then click **Speichern und verbinden**.

Finally add the IPv4 addresses of the LAN devices to route. They must use the
host's LAN IP as gateway. The **Konfiguration** button next to each device
shows the values to enter on the device.

To build the image from source instead of pulling it:

```bash
docker build -t sigarov/awg-lan-panel:2.1.2 .
```

## Important environment variables

The optional `.env` file can override the defaults used by `compose.yaml`.

| Variable | Default | Purpose |
|---|---|---|
| `AWG_DEV` | `awglan` (compose) | Interface created from the `.conf` |
| `LAN_DEV` | `enp1s0` | LAN interface |
| `LAN_CIDR` | `192.168.10.0/24` | Directly reachable local network (bypass) |
| `AWG_TABLE` / `AWG_RULE_PRIO` | `100` / `100` | Policy routing table and rule priority |
| `PANEL_ALLOWED_NET` | empty | Optional comma-separated CIDRs allowed to be added |
| `CLIENT_DNS` | `1.1.1.1, 9.9.9.9` | DNS suggestion shown on client pages |
| `SAMPLE_INTERVAL` | `30` | Seconds between counter samples |
| `SPEED_INTERVAL` | `2` | Seconds between speed samples |
| `PANEL_SECRET` | empty | Optional session signing key; if empty, a random key is generated on every start |
| `PANEL_COOKIE_SECURE` | `0` | Set `1` when served only via HTTPS |
| `LOG_LEVEL` | `INFO` | Log verbosity |

The data directory `/config` holds `panel.db` (users, devices, settings, daily
traffic), `awglan.conf` (mode `0600`) and a human-readable `clients.list`.
Back up this directory; it contains the tunnel private key and usage history.

## Network behaviour

- For each selected IP: `ip rule from <IP> lookup 100 priority 100`,
  `ip route replace default dev awglan table 100`.
- LAN route exception: `192.168.10.0/24 dev enp1s0 table 100`.
- NAT/FORWARD/MSS rules are managed idempotently with `iptables -w 5`.
- Accounting uses the dedicated chain `AWG_LAN_ACCT` (before ACCEPT rules), with
  one byte counter per device and direction.
- When the tunnel is disconnected, a blackhole route prevents selected devices
  from leaking to the normal Internet connection.
- `/healthz` is an unauthenticated liveness endpoint returning `ok`.
  `/`, `/settings`, `/api/speed` and other functions require login.

## Security notes

- Default login is `admin` / `admin`; change it in the settings. The panel is
  intended for a trusted local network. Do not expose port 8080 to the Internet
  without a reverse proxy with HTTPS and a strong password.
- The container has host networking and `NET_ADMIN`, which is powerful.
  Run only trusted images and keep backups.
- Private and preshared keys are never logged and not displayed after saving.
  `awg show` output is filtered so only handshake/transfer/status lines appear.
- DNS is not redirected. If clients use the local router as DNS, queries may
  leak or fail. Configure public DNS on the clients.
- IPv6 is not routed by the panel.

## Development and tests

The test suite is designed to run without changing the host: it mocks calls to
`awg`, `awg-quick`, `ip` and `iptables`.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The source tree contains `app.py`, `Dockerfile`, `compose.yaml`, `.env.example`,
the requirements files, the tests and the documentation. The English README is
also the source for the Docker Hub repository description.

### GitHub Actions

- [`CI`](.github/workflows/tests.yml) runs the pytest suite for pushes to
  `main` and pull requests on Python 3.12 and 3.14.
- [`Docker image`](.github/workflows/docker-image.yml) builds the `linux/amd64`
  image for pull requests and pushes to `main` without publishing it. Pushing a
  version tag such as `v2.1.3` publishes the matching image tag to Docker Hub
  and updates `latest` for stable versions.
- The Docker workflow can also be started manually. It builds without pushing
  by default; with `publish=true` and a Docker `tag` it pushes that tag.
- Publishing uses the repository secrets `DOCKERHUB_USERNAME` and
  `DOCKERHUB_TOKEN`. The token is a Docker Hub access token with `repo:write`.

## Documentation

- [German documentation](README.de.md)
- [Changelog](CHANGELOG.md)
- [Published Docker image](https://hub.docker.com/r/sigarov/awg-lan-panel)

## License

[MIT](LICENSE)
