# Docker-Probe für den HA-Host-Agenten

**Nur Testpfad.** Diese Probe lief in Docker Desktop (WSL2, Linux 5.15) mit
Debian 12, Keepalived **2.2.7** (gepinnt), iproute2 6.1.0 und Python 3.11.2.
Sie hat keine vorhandenen Images überschrieben und nichts am Original-Repo
geändert. Das Test-Image heißt `awg-ha-probe:base` (lokal, austauschbar).
Seit der achtundzwanzigsten Sitzung läuft die komplette Probe (Konfigtest,
Ein-Node- und Zwei-Node-E2E mit `auto_return` 0 **und** 1) auch als
CI-Job `probe` in `.github/workflows/tests.yml` – mit dem lokalen
`health`-Container als Probe-Ziel, also ohne Internetzugriff.

Die Probe ersetzt die echte Zielumgebung nicht (siehe Grenzen unten), belegt
aber erstmals auf echtem Linux mit echtem Keepalived: Generator-Syntax,
Track-Gewichte, Notify-Kette, Policy-Regel, echte HTTPS-Probe durch den
„Tunnel", VIP-Wanderung, manuellen Wechsel und Failover.

**Nachtrag fünfte Sitzung:** Die reale Ein-Node-Host-Abnahme auf Ubuntu 26.04
mit systemd, Keepalived 2.3.4 und echtem `awglan`-Tunnel ist inzwischen
durchgeführt (siehe [`../ha/deploy/README.md`](../ha/deploy/README.md)); die
Generatorausgabe mit globalem `track_file` wurde hier mit Keepalived 2.2.7
erneut geprüft (`config_test.py` exit 0, `run_e2e.py` → `E2E-PROBE OK`). Die
„Grenzen“ unten beschreiben weiterhin die Docker-Desktop-Probe.

## Dateien

| Datei | Läuft wo | Zweck |
|---|---|---|
| `Dockerfile` | Build | Debian-12-Image mit `keepalived`, `iproute2`, `python3`, `pytest`, `tcpdump` |
| `probe_common.py` | Container | Modelle/Fixtures für die Probe |
| `config_test.py` | Container | generierte Konfiguration mit `keepalived --config-test` prüfen |
| `single_node_probe.py` | Container | ein Keepalived: MASTER/BACKUP, FAULT, Hold-Priorität 254, Health-Priorität 90 |
| `compose.yaml` | Host | zwei Nodes (`awg-ha-probe-a`, `awg-ha-probe-b`) an zwei Bridges (`lan`, `wan`) |
| `container_main.py` | Container | Interfaces erkennen, Tunnel-Tabelle 100 setzen, Agent starten |
| `keepalived-service.sh` | Container | Ersatz für `systemctl reload-or-restart keepalived` (kein systemd im Container) |
| `run_e2e.py` | Host | automatischer Zwei-Node-Ablauf über `docker compose`/`docker exec` |

## Ausführen

Voraussetzung: Docker Desktop mit laufendem Linux-Engine.

```powershell
cd awg-lan-panel-ha

# Test-Image bauen (neues Tag, überschreibt kein vorhandenes Image)
docker build -t awg-ha-probe:base -f probe-docker/Dockerfile probe-docker

# 1) Unit-Tests auf Linux/POSIX (AF_UNIX-Servertests laufen hier wirklich)
docker run --rm -v "${PWD}:/repo:ro" -w /repo awg-ha-probe:base python3 -m pytest -q tests_ha
#   -> 283 passed, 1 skipped  (Skip: Windows-/Nicht-AF_UNIX-Test)

# 2) Keepalived-Konfigurationstest
docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW -v "${PWD}:/repo:ro" -w /repo `
  awg-ha-probe:base python3 /repo/probe-docker/config_test.py
#   -> config-test exit: 0

# 3) Ein-Node-Probe mit echtem Keepalived
docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW -v "${PWD}:/repo:ro" -w /repo `
  awg-ha-probe:base python3 /repo/probe-docker/single_node_probe.py
#   -> EIN-NODE-PROBE OK

# 4) Zwei-Node-E2E (startet/entfernt die Container selbst; Dauer ca. 1,5–2 min)
python probe-docker/run_e2e.py
#   -> E2E-PROBE OK  (auto_return=false)
AUTO_RETURN=1 python probe-docker/run_e2e.py
#   -> E2E-PROBE OK  (auto_return=true, Preemption-Pfad)

# Container zum Debuggen stehen lassen:
python probe-docker/run_e2e.py --keep
docker compose -f probe-docker/compose.yaml down
```

Das Probe-Ziel ist standardmäßig der lokale `health`-Container
(`http://10.88.0.9:8000/generate_204`, HTTP 204); mit
`PROBE_URL=…` lässt sich weiterhin ein externes Ziel setzen.

Der E2E-Lauf braucht die Docker-CLI auf dem Host. Der Socket der Agenten liegt
im Container unter `/tmp/awg-ha-probe/<role>/run/agent.sock`; bedient wird mit
`docker exec awg-ha-probe-a python3 -m ha.ctl --socket <pfad> status`.

## Was der E2E-Lauf geprüft hat

- **Echte Tunnelprobe:** `ha.probe` löst `www.google.com` auf und holt
  `https://www.google.com/generate_204` per HTTPS über `SO_BINDTODEVICE=eth1`
  + `SO_MARK=0x4841`; die Agent-Regel
  `110: from all fwmark 0x4841 lookup 100` und die Test-Tabelle 100
  (`default via 10.88.0.1 dev eth1`) leiten die markierten Pakete über das
  zweite Interface. Status: HTTP 204, `bytes_read=0`, Latenz ~127 ms.
- **Wahl/Prioritäten:** A (Basis 150) master mit Haltebonus → effektiv 254;
  B (Basis 100) Backup → 100. VIP `10.77.0.100/24` liegt nur auf dem Master.
- **Manueller Wechsel A:** A → YIELDING/FAULT, B wird Master mit Haltebonus
  254; nach Ablauf der Schonfrist bleibt A BACKUP (auto_return=false) — B
  hält mit 254 gegen A's 150. VIP wechselt zu B.
- **Manueller Wechsel B:** A wird wieder Master mit 254, VIP zurück auf A.
- **Tunnelausfall A:** Tabelle 100 auf `unreachable` → Probe scheitert, A
  unhealthy (effektiv 90 = 150 − 60), B preemptet und hält 254. Route wieder
  heil → A healthy 150, bleibt aber BACKUP (B hält). VIP auf B.
- **Wartung/Deaktivieren** (manuell geprüft): `maintenance on` auf dem Master
  → FAULT des Masters, Partner übernimmt; `maintenance off` bringt ihn nur als
  Backup zurück. `disable` auf dem Master → Partner übernimmt; `enable`
  bringt nur BACKUP. Jeweils VIP beim Partner.
- **Container-Neustart von A:** B übernimmt in der Lücke; A startet wieder,
  lädt Zustand (Admin aktiviert, Rollen-Historie), Health beginnt als
  `UNKNOWN` (90), wird healthy (150) und bleibt BACKUP, weil B mit 254 hält.
  VIP bleibt bei B. Der Agent startet dabei Keepalived auch bei unverändertem
  Konfig-Digest neu (siehe Änderung unten).

## Bei der Probe gefundene und behobene Punkte

1. **Keepalived startete nach Agent-/Host-Neustart nicht, wenn der
   Konfig-Digest gleich blieb.** `KeepalivedInstaller.apply(...)` bekam
   `ensure_running=True`: bei gleichem Digest wird jetzt einmal
   `reload_command` (`systemctl reload-or-restart keepalived`) ausgeführt. Der
   Agent merkt sich das für den ersten erfolgreichen Apply und wiederholt es
   nach Fehlern. Auf Ubuntu ist `reload-or-restart` auch für einen inaktiven
   Dienst ein Start (systemd-Semantik).
2. **Container-Neustart + Keepalived-PID-Dateien:** Keepalived prüft auch die
   PID-Datei des VRRP-Kindprozesses (Debian-Default `/run/vrrp.pid`). Nach
   einem Container-Neustart kollidierten alte PIDs mit neuen Prozessen →
   „daemon is already running". Die **Probe-Hilfsskripte** entfernen jetzt
   eigene und alte PID-Dateien und übergeben `-p`/`-r` in den Runtime-Ordner.
   Das ist ein Container-/Probe-Thema (echte systemd-Hosts räumen `/run` beim
   Boot), kein Agent-Fehler.
3. Die Linux-Container-Tests bestätigen die bisher auf Windows übersprungenen
   AF_UNIX-Servertests (danach 283 passed, 1 skipped).

## Grenzen

- Zwei Docker-Bridges (`lan` 10.77.0.0/24, `wan` 10.88.0.0/24) ersetzen die
  physische Topologie; der „Tunnel" ist ein zweites Docker-Interface mit NAT,
  kein echter AWG-Tunnel. Der echte AWG-Pfad bleibt zu prüfen.
- Kein systemd: Reload/Start läuft über `keepalived-service.sh`; die
  mitgelieferte systemd-Unit ist weiterhin ungetestet.
- `auto_return=true` wurde nicht live durchgespielt (nur Unit-Tests).
- Kein Host-Neustart, kein Paketverlust-/Verzögerungstest, kein IPv6.
- Docker-Desktop-Timing weicht von echter Hardware ab.
- Die E2E-Skripte sind Testwerkzeug und nicht Teil des Agentenpakets.
