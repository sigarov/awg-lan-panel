# Host-Agent – Betriebsnotizen

**Stand (Version 2.3.0):** Der Agent ist mit Fakes und lokalen
Tests abgesichert, in einer **Docker-Probe** mit echtem Keepalived 2.2.7 in
zwei Containern geprüft und jetzt zusätzlich auf einem **echten Ubuntu-26.04-Host
mit echtem AmneziaWG-Tunnel** abgenommen (Keepalived 2.3.4, systemd-Unit, echter
`awglan`-Tunnel, HTTPS-Probe, Policy-Regel, VIP, enable/disable/Wartung/switch/
  reload, Agent- und Host-Neustart; Panel-Image 2.2.x inklusive
  Geräte-Revision). Der echte **Zwei-Node-Failover** wurde anschließend
  zwischen einem physischen Ubuntu-26.04-Host und einer Ubuntu-26.04-VM live
  bestätigt (Wartung, Agent-Stopp/-Start, VM-Neustart, Preemption). Details unter
  „Reale Abnahme“ und in
[`probe-docker/README.md`](../../probe-docker/README.md).

## Bausteine

| Modul | Aufgabe |
|---|---|
| `ha.agent` | Dienst: Konfig-Watch, Probe-Thread, Ticks, Kommandos, Keepalived-Installation |
| `ha.agentstate` | persistenter Zustand (`state.json`), Rollen-Transitionen, letzte Probe-Runde |
| `ha.keepalived` | Konfigurationsgenerator, Track-Dateien, Rollen-Ereignisse, Installer/Reload |
| `ha.notify` | Keepalived-Notify-Helfer: hängt Rollen-Ereignis an `role-events.jsonl` |
| `ha.probe_exec` | killbarer dauerhafter Probe-Worker (`--loop`) + `SubprocessProbeRunner` |
| `ha.routing` | idempotente Policy-Regel `fwmark <mark> lookup <table> priority <prio>` |
| `ha.ipc`, `ha.ctl` | Unix-Socket-API und Kommandozeilen-Client |
| `ha.status` | JSON-Statusmodell |
| `ha.panel` | Panel-Seite: Einstellungen/Formwerte, atomare Dateien, Peer-Paket (kein Flask) |

## Voraussetzungen auf dem Host

- Linux (physischer Host oder VM; in einer VM gebrückte Netzwerkkarte und
  Kernelmodul `amneziawg` für den Gast-Kernel, z. B. per DKMS) mit `keepalived`
  (Track-Files mit Gewichten, `notify`-Zusatzargumente), `iproute2` und systemd;
  Python ≥ 3.10. In der Realabnahme: Ubuntu 26.04.1 LTS,
  Keepalived 2.3.4, iproute2 6.19.0, Python 3.14.4; die Docker-Probe nutzt
  Debian 12 mit Keepalived 2.2.7 und Python 3.11.
- Root-Rechte für `SO_BINDTODEVICE`, `SO_MARK`, die `ip rule` und Keepalived.
- Das Panel nutzt eine Tunnel-Tabelle (`AWG_TABLE`, Standard `100`). Der Agent
  braucht denselben Wert als `--tunnel-table`. Die Probe-Markierung ist
  `--probe-mark` (Standard `0x4841` = 18497). Die Regel wird nur ergänzt,
  nie eine fremde Regel verändert.
- `/etc/keepalived/keepalived.conf` gilt als **vollständig vom Agenten
  verwaltet** und wird bei jeder Konfigurationsänderung überschrieben. Wer
  dort weitere Instanzen pflegt, muss den Zielpfad (`--keepalived-config`) auf
  eine dedizierte, per `include` eingebundene Datei umbiegen – das ist noch
  nicht vorgesehen.
- **`keepalived.service` nicht von systemd automatisch starten lassen:**
  `systemctl disable keepalived` (nicht `mask`). Die Unit bleibt startbar; der
  Agent startet bzw. lädt Keepalived selbst per `reload-or-restart`, erst
  nachdem er die Track-Dateien geschrieben hat. Sonst startet Keepalived beim
  Boot früher als der Agent und läuft mit fehlenden Track-Dateien kurz ohne
  Inhibit-/Health-Gewicht (in der Abnahme beobachtet, siehe unten).

## Einrichtung (Ubuntu 26.04, abgenommen)

1. `ha/` (bzw. das Repo) nach `/opt/awg-lan-panel-ha` legen (Eigentümer root,
   `WorkingDirectory` der Unit).
2. `apt-get install keepalived iproute2`; die Unit
   `ha/deploy/awg-lan-panel-ha-agent.service` nach
   `/etc/systemd/system/` kopieren, Pfade prüfen. Danach
   `systemctl disable keepalived` (siehe Voraussetzungen).
3. Konfiguration nach `/etc/awg-lan-panel-ha/`:
   - `node.json` – `NodeConfig` (node-lokal, inkl. Peer)
   - `cluster.json` – `ClusterConfig` mit gleicher `cluster_id`/`revision` auf
     beiden Nodes
   Beide werden streng validiert (`NodeConfig.from_json`,
   `ClusterConfig.from_json`, `validate_node_with_cluster`) und müssen ein
   vollständiges Paar beschreiben. Solange die Dateien fehlen/ungültig sind,
   startet der Agent nicht (Exit-Code 2). Die **Panel-Anbindung** erzeugt
   diese Dateien atomar über „HA → HA-Konfiguration“ im Panel (siehe unten);
   der Agent liest sie in jedem Tick neu ein. Das Panel leitet die Revision
   aus Cluster-Änderungen und der Geräteliste ab.
4. `systemctl daemon-reload && systemctl enable --now awg-lan-panel-ha-agent`.
5. HA ist bewusst **default aus**. Aktivieren mit
   `python3 -m ha.ctl enable` (als erlaubter UID, standardmäßig derselbe UID
   wie der Agent, also root). Weitere Befehle: `disable`,
   `maintenance on|off`, `switch`, `reload`, `probe-now`, `status [--json]`.
   `AWG_HA_SOCKET` oder `--socket` wählt den Socket. Standardmäßig – auch ohne
   `--socket` – liegt er unter `/run/awg-ha-panel/agent.sock`
   (`RuntimeDirectory=awg-ha-panel`, 0700, Socket 0600).

## Panel-Anbindung (Docker)

- Das Panel-Image enthält die HA-Anbindung: `Dockerfile` kopiert `ha/` mit
  (`COPY ha/ ./ha/`). Seit **2.2.0** ist sie im veröffentlichten Image
  enthalten; aktuell ist `sigarov/awg-lan-panel:2.3.0` (und `latest`); das
  ältere Image `2.1.2` hat sie noch nicht.
- `compose.yaml` bindet zusätzlich ein:
  - `/run/awg-ha-panel:/run/awg-ha-panel` – **nur** das Socket-Verzeichnis der
    Unit (0700). Ein Mount unter dem tmpfs `/run` ist zulässig; Docker legt den
    Bind-Mount über das tmpfs.
  - `/etc/awg-lan-panel-ha:/config/ha` – das Panel schreibt dorthin
    `node.json`/`cluster.json` (= `/etc/awg-lan-panel-ha` auf dem Host, wo
    die Unit `--config-dir` liest).
- Env im Compose: `AWG_HA_SOCKET=/run/awg-ha-panel/agent.sock`,
  `AWG_HA_CONFIG_DIR=/config/ha`; optional `AWG_HA_TIMEOUT` (Sekunden,
  Standard 5). Der Panel-Container läuft als root (UID 0) und passt damit zur
  Standard-UID-Freigabe des Agenten (`SO_PEERCRED`); für den Socket-Client
  sind keine zusätzlichen Capabilities nötig.
- Im Panel: **HA** in der Navigation → Status/Aktionen, „HA-Konfiguration
  bearbeiten“ für beide Nodes + Cluster. Die Gegen-Node bekommt ihr eigenes
  `node.json` über das **Peer-Paket** (Download auf dieser Node, Import auf der
  Gegen-Node unter „HA-Konfiguration“).
- Die Geräteliste (`cluster.devices`) wird aus der Panel-Geräteliste
  abgeleitet; `/add`/`/del` erhöhen die Revision und schreiben `cluster.json`
  neu. Der Agent übernimmt sie im nächsten Tick. Beide Panels müssen dieselbe
  Geräteliste haben. Der automatische Abgleich läuft über `POST /ha/sync`
  (HMAC-signiert mit `PANEL_SYNC_SECRET`, Fallback `PANEL_SECRET`): auf
  beiden Nodes denselben Wert und denselben `PANEL_PORT` setzen; ohne Secret
  bleibt der Abgleich aus (fail-closed). Nur strikt größere
  (Revision, Geräteliste)-Stände werden übernommen.

## Was der Agent tut

- Beim Start: Zustand laden (beschädigt ⇒ beiseitelegen, konservativ neu
  beginnen), alten Gesundheitszustand auf `UNKNOWN` setzen (frische `rise`
  Erfolge nötig), Rollen/Admin/Transitionen behalten.
- Hysterese: eine Runde ist nur ok, wenn **alle** `probe_targets` ok sind.
  Jede Einzelprobe läuft als eigener, bei Budgetüberschreitung killbarer
  Python-Unterprozess (`ha.probe_exec`).
- Drei Track-Dateien in `<runtime-dir>`:
  `health.track` (0 gesund / 1 sonst, Gewicht −60),
  `hold.track` (1 nur gesunder Master bei `auto_return=false`, Gewicht
  `254 − Basis`), `inhibit.track` (1 bei deaktiviert, Wartung, laufendem
  manuellen Wechsel; Gewicht −254 ⇒ Keepalived `FAULT`).
- Keepalived-Konfiguration: `state BACKUP`, `version 2`, Basis-Priorität,
  VIP/VRID aus Cluster, NOTIFY=`python -m ha.notify …`. Die Track-Dateien
  werden global mit `track_file <name> { … }` definiert und in der
  `vrrp_instance` per `track_file { … }` referenziert (das frühere
  `vrrp_track_file` ist seit Keepalived 2.3.4 deprecated und wird nicht mehr
  erzeugt; 2.2.7 akzeptiert `track_file` ebenfalls). Neue Konfiguration
  wird erst mit `keepalived --config-test --use-file=<kandidat>` getestet,
  dann atomar ersetzt und per `systemctl reload-or-restart keepalived`
  geladen. Fehler stehen in `status.errors.keepalived` (Wiederholung nach 5 s).
  Beim ersten erfolgreichen Anwenden nach Agent-Start wird `reload-or-restart`
  auch bei unverändertem Digest einmal ausgeführt, damit ein inaktiver
  Keepalived-Dienst startet (Host-Neustart ohne separat aktivierten Dienst).
- Rollen-Ereignisse: `ha.notify` schreibt eine Zeile an
  `role-events.jsonl`; der Agent liest sie über einen persistierten Offset,
  speichert die letzten 64 Rollenwechsel in `state.json`.
- Beim Beenden wird `inhibit.track=1` geschrieben (Node geht in `FAULT`).
  Die Unit setzt dafür `RuntimeDirectoryPreserve=yes`: Ohne das entfernt
  systemd `/run/awg-lan-panel-ha` beim Stoppen, Keepalived verliert die
  Track-Datei und bleibt als MASTER mit VIP stehen (Befund 2026-12-27 im
  Zwei-Node-Aufbau).
- Probe-Regel wird nur hinzugefügt, wenn sie fehlt; Fehler stehen unter
  `status.errors.routing`, Wiederholung nach 5 s.

## Reale Abnahme (fünfte Sitzung, durchgeführt)

Host: Ubuntu 26.04.1 LTS (systemd, Python 3.14.4, iproute2 6.19.0,
Keepalived 2.3.4), echter AmneziaWG-Tunnel `awglan` (10.8.1.2/32) mit
Tabelle 100 (`default dev awglan`), LAN `enp1s0` 192.168.10.97/24. Das Panel
lief als Container mit dem aus der Arbeitskopie gebauten Image
(`sigarov/awg-lan-panel:2.1.2-ha`), `read_only`, Socket- und
Config-Bind-Mounts. Die Gegen-Node war nur ein **Platzhalterprofil** (eigene
Node-ID, 192.168.10.98, Basis 100); es gab keinen zweiten Host im LAN.

Bestätigt auf dem echten Host und mit echtem Tunnel:

1. **Keepalived 2.3.4:** `--config-test` akzeptiert die erzeugte Datei;
   Track-Gewichte wirken live (Health 150→90, Hold 150→254, Inhibit → FAULT).
   Die Umstellung auf `track_file` ist zusätzlich mit Keepalived 2.2.7
   geprüft (`config-test exit 0`, Docker-Zwei-Node-E2E erneut `E2E-PROBE OK`).
2. **Track-Dateien und Start/Reload:** Nach dem Schreiben der Track-Dateien
   durch den Agenten wirken sie sofort (Reload und Neustart). Beim
   Agent-Neustart startet Health als `UNKNOWN` (Priorität 90), Keepalived
   verlässt MASTER über FAULT/BACKUP und wird nach `rise=2` wieder gesund
   (150) und mit Haltebonus 254 erneut MASTER (ca. 4 s, Ein-Node-Betrieb).
3. **Policy-Regel/Probe:** Der Agent ergänzt
   `110: from all fwmark 0x4841 lookup 100`; die Probe holt
   `https://www.google.com/generate_204` über `SO_BINDTODEVICE=awglan` +
   `SO_MARK=0x4841` realmente durch den Tunnel: HTTP 204, ca. 275–317 ms.
   Status: `health=healthy`, keine Fehler in `config`, `keepalived`, `routing`,
   `probe`.
4. **Abläufe live (über Panel-Aktionen und `ha.ctl`):**
   - `enable` (auto_return=true): FAULT→BACKUP→MASTER in ca. 3,4 s,
     Priorität 150; VIP `192.168.10.200/24` liegt auf `enp1s0`, ARP/Ping aus
     dem LAN funktioniert.
   - `auto_return=false` (Revision 2): Health wird zurückgesetzt; als gesunder
     Master ist der Haltebonus 104 aktiv ⇒ effektiv 254. Beide Varianten
     (`auto_return` true/false) wurden also live gesehen.
   - `switch`: 15 s YIELDING, `inhibit.track=1` ⇒ FAULT, VIP wird entfernt;
     nach Ablauf BACKUP→MASTER (ohne Gegen-Node wählt sich die Node selbst
     wieder; mit echter Gegen-Node würde diese übernehmen – **nicht** live
     geprüft).
   - Wartung an: FAULT, VIP weg; Wartung aus: BACKUP→MASTER, 254.
     `disable`: DISABLED/FAULT, VIP weg; `enable`: wieder MASTER.
   - `reload` und `probe_now` über die Panel-Route funktionieren.
   - Gerät über `/add` hinzugefügt (`192.168.10.250`): Revision 3, Agent
     übernimmt sie im nächsten Tick (Health-Reset), Panel „synchron“;
     `/del` → Revision 4, zurück auf die zwei echten Geräte.
   - Panel-Image aus der Arbeitskopie, `docker compose up -d` (Recreate),
     Panel-Neustart: Konfiguration/Status/Session-Verhalten wie dokumentiert.
5. **Host-Neustart:** Mit `systemctl disable keepalived` startet der Agent
   (enabled) und lädt/startet Keepalived selbst; die Track-Dateien existieren
   dabei schon. Nach dem Boot: alle Container und Units oben, `awglan` und die
   Policy-Regel wieder da, VIP und MASTER nach ca. 5 s, Health wechselt
   `unknown → unhealthy → healthy` (Tunnel kommt erst einige Sekunden nach dem
   Agenten), danach Priorität 150→254; Ping auf die VIP funktioniert.
6. **Rechte/Pfade:** `/run/awg-ha-panel` 0700 root, `agent.sock` 0600 root,
   `/run/awg-lan-panel-ha` 0700, Track-Dateien 0644, `state.json` 0600,
   `/etc/awg-lan-panel-ha` 0755, `node.json`/`cluster.json` 0644,
   `/etc/keepalived/keepalived.conf` 0644. Die Unit liegt unter
   `/etc/systemd/system`, `RuntimeDirectory`/`StateDirectory` funktionieren
   auch nach dem Reboot (0700).

Bei der Abnahme gefunden und behoben:

- **Deprecation-Warnung Keepalived 2.3.4:** `vrrp_track_file` → global
  `track_file` (siehe „Was der Agent tut“). Auf 2.3.4 keine Warnung mehr.
- **Boot-Reihenfolge:** Bei aktiviertem `keepalived.service` startete
  Keepalived beim Boot vor dem Agenten und meldete
  „track file … not found, ignoring“; es lief kurz mit Basispriorität 150
  ohne Inhibit-/Health-Gewicht. Fix ohne Codeänderung: `systemctl disable
  keepalived` (Agent startet die Unit nach dem Schreiben der Track-Dateien).
  Zweiter Reboot damit: keine solchen Warnungen, Start mit Priorität 90
  (Health `UNKNOWN`), danach MASTER und 254 wie erwartet.

Weiterhin offen:

- `auto_return=false` im Zusammenspiel beider Nodes (der Haltebonus wurde
  bisher nur im Ein-Node-/Container-Aufbau live gesehen).
- Paketverlust-/Timing-Tests; Beobachtung des Zeitfensters zwischen
  Keepalived-Become-Master und dem Schreiben von `hold.track=1`
  (Notify → Agent-Tick ≤ 0,2 s) unter Last.
- IPv6 ist nicht vorgesehen. Docker-Desktop-Timing ist kein Ersatz für einen
  Linux-Host oder eine Linux-VM.
