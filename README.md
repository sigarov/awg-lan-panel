[![CI](https://github.com/sigarov/awg-lan-panel/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/sigarov/awg-lan-panel/actions/workflows/tests.yml)
# AWG LAN Panel

**Version 2.3.0** · [Source code](https://github.com/sigarov/awg-lan-panel) · [Deutsch](README.de.md) · [Changelog](CHANGELOG.md) · [Docker Hub](https://hub.docker.com/r/sigarov/awg-lan-panel)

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

> **Linux host required – physical or virtual.** The panel runs on a physical
> Linux machine as well as in a Linux VM (for example Ubuntu 26.04 under
> Proxmox, Unraid, KVM, ESXi or Hyper-V). It uses `network_mode: host` and
> `NET_ADMIN` to create an AmneziaWG interface and manage routing, firewall
> accounting and NAT on that Linux host, so it cannot run inside Docker Desktop
> on Windows or macOS. In a VM, attach the network adapter as a **bridge** (not
> NAT or macvtap) so LAN devices can use the VM as their gateway, and install
> the `amneziawg` kernel module for the guest kernel (for example via DKMS).
> The host needs a working `awg-router` client configuration for this panel
> (e.g. a client named “Ubuntu GW”).

## Docker image

The published image is **[sigarov/awg-lan-panel](https://hub.docker.com/r/sigarov/awg-lan-panel)**:

```bash
docker pull sigarov/awg-lan-panel:2.3.0   # pinned
# or
docker pull sigarov/awg-lan-panel:latest
```

- `linux/amd64`, `linux/arm64`
- Based on Ubuntu 26.04; includes `amneziawg-tools` (`awg`, `awg-quick`),
  `amneziawg-go` (userspace tunnel fallback), `iproute2`, `iptables`,
  `conntrack`, Python 3.14, Flask and Waitress
- Current digest: `sha256:c5669919b9b5bdceb95a6af2497edc495b9f7451b919328f4cc6eba22b5f640a`
- `2.3.0` is pinned; `latest` currently points to the same image
- Older tags `1.0.0`–`2.2.3` remain available (`2.1.2` and earlier without HA)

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
  ~2 seconds while the device page is open (on demand via `/api/speed`, updated
  without a page reload). No speed polling runs while nobody has the page open.
- **LAN bypass** — the local subnet stays reachable directly; Internet traffic
  continues through the tunnel.
- **Login and settings** — session login with hashed passwords and CSRF
  protection. First start: `admin` / `admin`; username/password can be changed
  in the settings. No forced password change.
- **Per-device client configuration page** — shows the IPv4 address, subnet
  mask, gateway (host), DNS suggestion and IPv6 note.
- **Custom device names** — enter an optional display name per device directly
  in the hostname column (up to 64 characters, Unicode and spaces allowed).
  Leaving it empty falls back to reverse DNS. The name is display-only and does
  not change routing, tunnel or client configuration; with HA enabled it is
  synced to the peer panel.
- **Self-healing rules** — every 30 seconds `ip_forward`, NAT rules, `ip rule`s,
  table routes and the accounting chain are checked and repaired if needed.
  “Reparieren” resets a device's conntrack entries and reapplies rules.
- **Optional high availability (HA)** — host agent with Keepalived VRRP,
  weighted health/hold/inhibit track files, an HTTPS probe through the
  tunnel, a panel page for status, configuration and actions, and peer-bundle
  export/import. See [High availability](#high-availability-ha-optional).
- **Two-step remove** — the first click only shows a warning; only “Ja,
  entfernen” removes the device.
- Hardened container: read-only root filesystem, `cap_drop: ALL` plus only
  `NET_ADMIN`, `no-new-privileges`, tmpfs `/tmp` and `/run`, Docker healthcheck.

## Requirements

1. A Linux host, physical or virtual (tested on Ubuntu 26.04; a physical host
   paired with an Ubuntu 26.04 VM is validated for two-node HA), with Docker
   Engine and Compose v2. For a VM, use a bridged network adapter.
2. `amneziawg` kernel module loaded on the host. In a VM, install the module
   for the guest kernel (for example via DKMS). Also a client configuration
   created in `awg-router` for this panel.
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
    image: sigarov/awg-lan-panel:2.3.0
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
This minimal example omits the optional HA bind-mounts and `AWG_HA_*`
variables; the repository's `compose.yaml` already includes them.

Open `http://<host-ip>:8080` and sign in with `admin` / `admin`. Change the
password in **Einstellungen**. Under **Einstellungen → Tunnel / AWG Router**,
paste the `.conf` of the `awg-router` client created for this panel or upload
the file, then click **Speichern und verbinden**.

Finally add the IPv4 addresses of the LAN devices to route. They must use the
host's LAN IP as gateway. The **Konfiguration** button next to each device
shows the values to enter on the device.

To build the image from source instead of pulling it:

```bash
docker build -t sigarov/awg-lan-panel:2.3.0 .
```

## High availability (HA, optional)

Since version 2.2.0, an optional two-node HA mode is available: two Linux hosts
in the same LAN share a Keepalived VRRP VIP; the healthy, enabled master owns
the VIP. Both nodes can be physical hosts or VMs (mixed physical + VM is
validated).
The host agent in [`ha/`](ha/) checks the tunnel with an HTTPS probe and
drives Keepalived through weighted track files. Configuration, status and
actions (enable/disable, maintenance, switch, reload, immediate probe) are on
the **HA** page in the panel.

Each node needs Linux (physical or VM) with systemd, `keepalived`, `iproute2`
and Python ≥ 3.10
(validated on Ubuntu 26.04.1 LTS with Keepalived 2.3.4; Keepalived 2.2.7 in
the container probe), root (for `SO_BINDTODEVICE`, `SO_MARK`, `ip rule` and
Keepalived) and the same tunnel table as the panel (`AWG_TABLE`, default
`100`; `--tunnel-table 100` in the unit).

The shipped [`compose.yaml`](compose.yaml) already contains the two host
bind-mounts and the `AWG_HA_*` variables used by the panel. To enable HA on a
node:

1. Copy this repository (or at least `ha/`) to `/opt/awg-lan-panel-ha` (owner
   root) and install Keepalived and iproute2:
   `sudo apt-get install keepalived iproute2`.
2. Install the unit, keep systemd from starting Keepalived on its own and
   enable the agent:
   ```bash
   sudo cp ha/deploy/awg-lan-panel-ha-agent.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl disable keepalived    # not mask: the agent starts/reloads it
   sudo systemctl enable --now awg-lan-panel-ha-agent
   ```
   The agent writes the track files first and then starts or reloads
   Keepalived, so `keepalived.service` must be `disabled`. The target
   `/etc/keepalived/keepalived.conf` is managed completely by the agent.
3. On the first node open **HA → HA-Konfiguration bearbeiten** and enter both
   nodes and the cluster (VIP, VRID, probe targets, base priorities, timings,
   `auto_return`, LAN/tunnel interfaces, …), then save. Devices are derived
   from the panel's device list; adding or removing a device bumps
   `cluster.revision`. Download the **Peer-Paket**, import it on the second
   node (it becomes that node's local configuration) and make sure both
   panels have the same device list.
4. Both nodes read `node.json` and `cluster.json` from
   `/etc/awg-lan-panel-ha` (written by the panel through the bind mount) on
   every tick. Activate HA with **enable** in the panel (or
   `python3 -m ha.ctl enable`). The page shows role, health/probe, priority,
   yield time and the last transitions.

Agent state lives under `/var/lib/awg-lan-panel-ha` and
`/run/awg-lan-panel-ha` (state, track files, role events); the socket is
`/run/awg-ha-panel/agent.sock` (0600). The panel writes its configuration to
`/config/ha` in the container, which is `/etc/awg-lan-panel-ha` on the host.
Further details are in [`ha/deploy/README.md`](ha/deploy/README.md) and the
container probe is described in
[`probe-docker/README.md`](probe-docker/README.md).

Validation status:

- A real Ubuntu 26.04 host with a real AmneziaWG tunnel and Keepalived 2.3.4
  was validated: HTTPS probe through the tunnel (HTTP 204), VIP, `auto_return`
  on/off, maintenance, disable/enable, switch, reload, immediate probe, device
  revision, agent and host restart (2×).
- **Two-node failover was validated live between a physical Ubuntu 26.04 host
  and an Ubuntu 26.04 VM** (bridged NIC): VIP takeover and return on
  maintenance switch, agent stop/start, VM/agent restart and preemption with
  `auto_return=true`. The two-container Keepalived probe in `probe-docker/` and
  the unit tests also pass.
- The `auto_return=false` hold behavior in a real two-node pair, packet-loss
  and timing tests in a real two-node pair remain open.
- Changes to the device list, custom device names or the HA configuration are
  pushed to the peer panel automatically via `POST /ha/sync`. The payload is
  signed with an HMAC over `PANEL_SYNC_SECRET` (fallback `PANEL_SECRET`); both
  nodes need the same value and the same `PANEL_PORT`. Only a strictly greater
  (revision, device list, device names) tuple is adopted, so simultaneous
  changes cannot ping-pong. Without a shared secret, sync stays off
  (fail-closed). Manual peer-bundle import remains available as a fallback.
- The `auto_return=false` hold behavior in a real two-node pair, packet-loss
  and timing tests in a real two-node pair remain open.
- HA is IPv4-only, the agent runs as root and manages the complete Keepalived
  configuration file.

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
| `SPEED_INTERVAL` | `2` | Seconds between speed samples while the device page is open |
| `PANEL_PORT` | `8080` | HTTP port of the panel in host networking (also used by the container healthcheck) |
| `PANEL_BIND_ADDR` | `0.0.0.0` | Address the panel listens on (e.g. a LAN IP) |
| `PANEL_THREADS` | `8` | Waitress threads serving HTTP requests |
| `PANEL_LOGIN_MAX_FAILURES` | `5` | Failed logins per client IP and username before lockout |
| `PANEL_LOGIN_LOCKOUT` | `30` | Initial lockout in seconds; doubles with each further failed attempt |
| `PANEL_LOGIN_LOCKOUT_MAX` | `900` | Upper bound for the login lockout in seconds |
| `PANEL_SECRET` | empty | Session signing key; set a fixed value (empty = random per start, invalidating sessions) |
| `PANEL_SYNC_SECRET` | `PANEL_SECRET` | Shared secret of both HA nodes for the automatic panel sync (HMAC). Set the same value on both nodes; empty disables sync (fail-closed) |
| `PANEL_COOKIE_SECURE` | `0` | Set `1` when served only via HTTPS |
| `LOG_LEVEL` | `INFO` | Log verbosity |
| `AWG_LIST` | `/config/clients.list` | Device list file inside the container |
| `PANEL_DATA` | directory of `AWG_LIST` | Data directory inside the container |
| `PANEL_DB` | `<PANEL_DATA>/panel.db` | SQLite file inside the container |
| `PANEL_TUNNEL_CONF` | `<PANEL_DATA>/awglan.conf` | Tunnel configuration inside the container |
| `WG_QUICK_USERSPACE_IMPLEMENTATION` | empty | Path to `amneziawg-go` (bundled at `/usr/local/bin`) for hosts without the kernel module |
| `AWG_HA_SOCKET` | `/run/awg-ha-panel/agent.sock` | Unix socket of the HA host agent (set in compose) |
| `AWG_HA_CONFIG_DIR` | `/config/ha` | Where the panel writes `node.json`/`cluster.json`; compose mounts it to `/etc/awg-lan-panel-ha` |
| `AWG_HA_TIMEOUT` | `5` | Timeout in seconds for HA agent requests |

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
`awg`, `awg-quick`, `ip` and `iptables`. The HA additions are covered by
`tests_ha/` and `tests/test_ha_panel.py`.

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
  version tag such as `v2.3.0` publishes the matching image tag to Docker Hub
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
