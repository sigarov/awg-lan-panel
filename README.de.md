[![CI](https://github.com/sigarov/awg-lan-panel/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/sigarov/awg-lan-panel/actions/workflows/tests.yml)
# AWG LAN Panel 2.3.0 (Deutsch)

[English documentation](README.md) · [Quellcode](https://github.com/sigarov/awg-lan-panel) · [Änderungen](CHANGELOG.md) · [Docker Hub](https://hub.docker.com/r/sigarov/awg-lan-panel)

Web-Panel für einen Ubuntu-Host: Ausgewählte LAN-Geräte werden anhand ihrer
IPv4-Adresse durch einen **AmneziaWG-Client-Tunnel** geleitet. Das Panel ist
der Client **„Ubuntu GW“** des `awg-router` und bekommt dessen `.conf` über
die Weboberfläche – kein Terminal, kein Docker-Compose-Secret.

```text
LAN-Geräte (Gateway = IP des Ubuntu-Hosts)
        │
        ▼
Ubuntu-Host: Panel verwaltet awglan (AmneziaWG-Client)
        │  .conf von Client „Ubuntu GW“ aus dem awg-router
        ▼
awg-router → Internet
```

Die LAN-Geräte selbst brauchen **keine WireGuard-App und keinen Schlüssel**.

> **Linux-Host erforderlich – physisch oder als VM.** Das Panel läuft auf einem
> physischen Linux-Rechner genauso wie in einer Linux-VM (z. B. Ubuntu 26.04
> unter Proxmox, Unraid, KVM, ESXi oder Hyper-V). Es nutzt `network_mode: host`
> und `NET_ADMIN`, um im Linux-Host die AmneziaWG-Schnittstelle, Routen,
> Firewall-Zähler und NAT zu verwalten; in Docker Desktop auf Windows oder macOS
> funktioniert es deshalb nicht. In einer VM die Netzwerkkarte als **Bridge**
> anbinden (nicht NAT oder macvtap), damit LAN-Geräte die VM als Gateway nutzen
> können, und das Kernelmodul `amneziawg` für den Gast-Kernel einrichten (z. B.
> per DKMS).

## Docker Hub

Das veröffentlichte Image liegt unter
**[sigarov/awg-lan-panel](https://hub.docker.com/r/sigarov/awg-lan-panel)**:

```bash
docker pull sigarov/awg-lan-panel:2.3.0
# oder der aktuelle Stand:
docker pull sigarov/awg-lan-panel:latest
```

Die feste Tag-Version `2.3.0` entspricht dem Inhalt von `latest` zum
Veröffentlichungszeitpunkt. Die früheren Tags `1.0.0`–`2.2.3` bleiben
unverändert erreichbar. Die mitgelieferte `compose.yaml` verwendet das
Docker-Hub-Image (kein lokaler Build nötig). Wer aus dem Quellcode bauen will:
`docker build -t sigarov/awg-lan-panel:2.3.0 .`

Aktueller Digest von `2.3.0` und `latest`:
`sha256:c5669919b9b5bdceb95a6af2497edc495b9f7451b919328f4cc6eba22b5f640a`.

## Funktionen

- **Tunnel / AWG Router:** `.conf` im Textfeld einfügen **oder** als Datei
  hochladen, dann „Speichern und verbinden“.
- Konfiguration wird mit `0600` im Daten-Volume gespeichert und nie wieder
  vollständig angezeigt. PrivateKey/PresharedKey landen nicht in Logs.
- AmneziaWG-Felder (`Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4`, `I1`,
  `HeaderProtectionKey`, …) bleiben erhalten. Unsichere `awg-quick`-Hooks
  (`PostUp`, `PreUp`, `SaveConfig`) und `DNS` werden verworfen;
  `Table = off` wird erzwungen, weil das Panel die Routen selbst verwaltet.
- Fehlgeschlagene neue Konfiguration → automatischer Rückfall auf die letzte
  funktionierende; bei der ersten Konfiguration wird kein halber Tunnel
  gestartet.
- **Anmeldung:** Erststart `admin` / `admin`; Passwort und Benutzername können
  in den Einstellungen geändert werden. Kein Zwangswechsel.
- **Client-Konfiguration:** pro Gerät eine Seite mit IPv4-Adresse, Subnetzmaske,
  Gateway (Host), DNS `1.1.1.1` / `9.9.9.9` und Hinweis IPv6 aus.
- **Eigene Gerätenamen:** In der Hostname-Spalte lässt sich pro Gerät ein
  optionaler Anzeigename eintragen (max. 64 Zeichen, Unicode und Leerzeichen
  erlaubt). Leer bedeutet wie bisher Reverse-DNS. Der Name ist reine Anzeige
  und ändert Routing, Tunnel und Client-Konfiguration nicht; im HA-Betrieb wird
  er zur Gegen-Node synchronisiert.
- **Verbrauchsanzeige:** Heute immer sichtbar; 7 Tage, 30 Tage und Gesamt über
  ein gemeinsames Dropdown in einer Spalte. Aktualisierung etwa jede Minute.
- **Aktuelle Geschwindigkeit:** pro Gerät ganz rechts ↓ Download / ↑ Upload in
  Mbit/s, Aktualisierung alle ca. 2 Sekunden, **solange die Geräteseite geöffnet
  ist** (on demand per `/api/speed`, ohne Seitenreload). Ohne geöffnete Seite
  werden keine Geschwindigkeitsproben ausgeführt.
- **Aktionen unter der IP:** „Konfiguration“, „Reparieren“ und „Entfernen“
  liegen in einer Reihe unter der IP-Adresse.
- **Sicheres Entfernen:** Der erste Klick zeigt nur eine Warnung mit
  „Ja, entfernen“ und „Abbrechen“; erst der zweite Klick löscht das Gerät.
- **LAN-Ausnahme:** `192.168.10.0/24` bleibt direkt über `enp1s0` erreichbar,
  Internet läuft weiter durch den Tunnel.
- **Verbindung reparieren:** Regeln neu anwenden, Verbindungsdaten des Geräts
  bereinigen und ARP-Eintrag auffrischen.
- **Optionaler HA-Betrieb (ab 2.2.0):** Host-Agent mit Keepalived,
  gewichteten Track-Dateien (Health, Haltebonus, Inhibit), HTTPS-Probe durch
  den Tunnel, HA-Seite mit Status, Konfiguration und Aktionen sowie
  Peer-Paket für die zweite Node. Details und Abnahmestand im Abschnitt
  [Hochverfügbarkeit](#hochverfügbarkeit-ha-optional).
- Waitress statt Flask-Entwicklungsserver, CSRF-Schutz, Security-Header,
  Docker-Healthcheck, gepinnte Python-Pakete.

## Voraussetzungen auf dem Host

- Linux-Host – physisch oder als VM – (getestet mit Ubuntu 26.04; ein
  physischer Host zusammen mit einer Ubuntu-26.04-VM ist für HA mit zwei Nodes
  abgenommen) mit Docker Engine und Docker Compose v2; das Image ist für
  `linux/amd64` gebaut. In einer VM die Netzwerkkarte als Bridge anbinden.
- Ubuntu mit geladenem Kernelmodul `amneziawg` (in einer VM für den Gast-Kernel
  einrichten, z. B. per DKMS) und funktionierender `awg-router`-Gegenstelle. Das
  Image enthält `awg`, `awg-quick`, `iproute2`, `iptables`, `conntrack`, Python 3
  und die gepinnten Pakete.
- `net.ipv4.ip_forward=1` (auf dem Host gesetzt).
- IPv6 im Router deaktiviert (dann keine IPv6-Sonderregeln nötig) oder separat
  behandelt; das Panel routet nur IPv4.
- Die Geräte nutzen die LAN-IP des Hosts als Gateway. Ihr DNS sollte nicht der
  Router sein, sondern z. B. `1.1.1.1`/`9.9.9.9`; sonst kann DNS ins Leere
  laufen. Eine optionale DNS-Sperre ist nicht aktiviert.
- Auf dem Host darf kein anderer Dienst und kein anderer Container dieselbe
  `awglan`-Schnittstelle verwalten.

## Schnellstart

Die mitgelieferte [`compose.yaml`](compose.yaml) verwendet das veröffentlichte
Image; ein lokaler Build ist nicht nötig. Im Projektordner auf dem Ubuntu-Host:

```bash
cp .env.example .env          # optional: LAN_DEV, LAN_CIDR usw. anpassen
mkdir -p config
sudo chown 0:0 config         # Container-Root muss schreiben können (cap_drop: ALL)
docker compose pull
docker compose up -d
```

Danach `http://HOST-IP:8080` öffnen (ersetze `HOST-IP` durch die LAN-IP des
Hosts).

### Erste Schritte

1. Anmelden mit `admin` / `admin`.
2. **Einstellungen → Tunnel / AWG Router** öffnen.
3. Im `awg-router` beim Client **„Ubuntu GW“** die `.conf` holen.
4. Inhalt einfügen oder `.conf` auswählen → **„Speichern und verbinden“**.
5. Optional in den Einstellungen Benutzername/Passwort ändern.
6. Die IPv4-Adressen der zu routenden LAN-Geräte hinzufügen. Die Geräte müssen
   die LAN-IP des Hosts als Gateway verwenden. Der Button **„Konfiguration“**
   neben einem Gerät zeigt die einzutragenden Werte.

Beim Speichern wird die `awglan`-Schnittstelle mit der neuen Konfiguration neu
angelegt. Die verwalteten Routing- und NAT-Regeln werden idempotent ergänzt.

## Hochverfügbarkeit (HA, optional)

Ab Version 2.2.0 gibt es einen optionalen HA-Betrieb für zwei Linux-Hosts im
selben LAN; beide Nodes können physische Hosts oder VMs sein (physischer Host
zusammen mit VM ist abgenommen). Keepalived verwaltet eine gemeinsame VRRP-VIP;
die gesunde, aktivierte Master-Node besitzt sie. Der Host-Agent in [`ha/`](ha/) prüft den
Tunnel per HTTPS-Probe und steuert Keepalived über gewichtete Track-Dateien.
Konfiguration, Status und Aktionen (Aktivieren/Deaktivieren, Wartung, Wechsel,
Reload, Sofort-Probe) liegen auf der Seite **HA** im Panel.

Voraussetzungen je Node: Linux (physisch oder VM) mit systemd, `keepalived`, `iproute2` und
Python ≥ 3.10 (abgenommen mit Ubuntu 26.04.1 LTS und Keepalived 2.3.4; die
Docker-Probe nutzt Keepalived 2.2.7), Root-Rechte (für `SO_BINDTODEVICE`,
`SO_MARK`, `ip rule` und Keepalived) sowie dieselbe Tunnel-Tabelle wie das
Panel (`AWG_TABLE`, Standard `100`; `--tunnel-table 100` in der Unit).

Die mitgelieferte [`compose.yaml`](compose.yaml) enthält bereits die beiden
Host-Bind-Mounts und die `AWG_HA_*`-Variablen des Panels. Zum Einrichten:

1. Dieses Repository (mindestens `ha/`) nach `/opt/awg-lan-panel-ha` legen
   (Eigentümer root) und Keepalived sowie iproute2 installieren:
   `sudo apt-get install keepalived iproute2`.
2. Die Unit installieren, systemd Keepalived nicht selbst starten lassen und
   den Agenten aktivieren:
   ```bash
   sudo cp ha/deploy/awg-lan-panel-ha-agent.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl disable keepalived    # nicht maskieren: der Agent startet/lädt sie
   sudo systemctl enable --now awg-lan-panel-ha-agent
   ```
   Der Agent schreibt zuerst die Track-Dateien und startet bzw. lädt
   Keepalived danach, deshalb muss `keepalived.service` `disabled` sein. Die
   Zieldatei `/etc/keepalived/keepalived.conf` wird vollständig vom Agenten
   verwaltet.
3. Auf der ersten Node **HA → HA-Konfiguration bearbeiten** öffnen und beide
   Nodes sowie den Cluster eintragen (VIP, VRID, Probe-Ziele,
   Basisprioritäten, Timings, `auto_return`, LAN-/Tunnel-Interfaces, …) und
   speichern. Die Geräteliste wird aus dem Panel abgeleitet; `/add` und `/del`
   erhöhen `cluster.revision`. Das **Peer-Paket** herunterladen und auf der
   zweiten Node importieren (dort wird die Gegen-Node zur lokalen Node); auf
   beiden Panels dieselbe Geräteliste sicherstellen.
4. Beide Nodes lesen `node.json` und `cluster.json` aus
   `/etc/awg-lan-panel-ha` in jedem Tick (das Panel schreibt sie über den
   Bind-Mount dorthin). HA im Panel mit **enable** aktivieren (oder
   `python3 -m ha.ctl enable`). Die Seite zeigt Rolle, Health/Probe, Priorität,
   Schonfrist und die letzten Rollenwechsel.

Agent-Zustand liegt unter `/var/lib/awg-lan-panel-ha` und
`/run/awg-lan-panel-ha` (Status, Track-Dateien, Rollen-Ereignisse); der Socket
ist `/run/awg-ha-panel/agent.sock` (0600). Das Panel schreibt seine
Konfiguration im Container nach `/config/ha` = `/etc/awg-lan-panel-ha` auf
dem Host. Weitere Details stehen in [`ha/deploy/README.md`](ha/deploy/README.md);
die Container-Probe ist in [`probe-docker/README.md`](probe-docker/README.md)
beschrieben.

Stand der Abnahme:

- Echter Ubuntu-26.04-Host mit einer Node, echtem AmneziaWG-Tunnel und
  Keepalived 2.3.4: HTTPS-Probe durch den Tunnel (HTTP 204), VIP,
  `auto_return` an/aus, Wartung, disable/enable, Wechsel, Reload, Sofort-Probe,
  Geräte-Revision sowie Agent- und Host-Neustart (2×) bestätigt.
- **Zwei-Node-Failover live zwischen einem physischen Ubuntu-26.04-Host und
  einer Ubuntu-26.04-VM** (gebrückte Netzwerkkarte) bestätigt: VIP-Übernahme
  und Rückkehr bei Wartungswechsel, Agent-Stopp/-Start, Neustart von VM/Agent
  sowie Preemption mit `auto_return=true`. Die Zwei-Container-Probe in
  `probe-docker/` und die Unit-Tests bestehen ebenfalls.
- Das Halteverhalten mit `auto_return=false` im realen Zwei-Node-Betrieb sowie
  Paketverlust-/Timing-Tests im realen Zwei-Node-Betrieb bleiben offen.
- Ein automatischer Abgleich von Geräteliste, eigenen Gerätenamen und Revision
  zwischen zwei Panels erfolgt jetzt über `POST /ha/sync`: Änderungen werden
  der Gegen-Node mitgeteilt. Der Payload ist mit einem HMAC über
  `PANEL_SYNC_SECRET` (Fallback `PANEL_SECRET`) signiert – beide Nodes brauchen
  denselben Wert und denselben `PANEL_PORT`; nur (Revision, Geräteliste,
  Gerätenamen)-Stände, die strikt größer sind als der eigene, werden
  übernommen (kein Ping-Pong bei gleichzeitigen Änderungen). Das manuelle
  Peer-Paket bleibt als Fallback. Ohne Secret wird nicht synchronisiert
  (fail-closed).
- HA ist nur für IPv4 vorgesehen, der Agent läuft als root und verwaltet die
  komplette Keepalived-Konfigurationsdatei.

## Umgebungsvariablen (Compose)

Die mitgelieferte `.env.example` dokumentiert die wichtigsten Werte; eine
`.env`-Datei ist optional.

| Variable | Standard | Bedeutung |
|---|---|---|
| `AWG_DEV` | `awglan` | Interface, das als AmneziaWG-Client angelegt wird |
| `LAN_DEV` | `enp1s0` | LAN-Interface |
| `LAN_CIDR` | `192.168.10.0/24` | direkt erreichbares LAN (Ausnahme vom Tunnel) |
| `AWG_TABLE` | `100` | Policy-Routing-Tabelle |
| `AWG_RULE_PRIO` | `100` | Priorität der `ip rule`s |
| `PANEL_ALLOWED_NET` | leer | optional erlaubte CIDRs für hinzufügbare Geräte |
| `CLIENT_DNS` | `1.1.1.1, 9.9.9.9` | DNS-Empfehlung auf der Client-Seite |
| `SAMPLE_INTERVAL` | `30` | Sekunden zwischen Zählerproben |
| `SPEED_INTERVAL` | `2` | Sekunden zwischen Geschwindigkeitsproben (Mbit/s), nur bei geöffneter Geräteseite |
| `PANEL_PORT` | `8080` | HTTP-Port des Panels im Host-Netz (auch für den Container-Healthcheck) |
| `PANEL_BIND_ADDR` | `0.0.0.0` | Adresse, an der das Panel lauscht (z. B. LAN-IP) |
| `PANEL_THREADS` | `8` | Waitress-Threads für HTTP-Anfragen |
| `PANEL_LOGIN_MAX_FAILURES` | `5` | Fehlversuche pro Client-IP und Benutzername bis zur Login-Sperre |
| `PANEL_LOGIN_LOCKOUT` | `30` | Erste Sperrzeit in Sekunden; verdoppelt sich je weiterem Fehlversuch |
| `PANEL_LOGIN_LOCKOUT_MAX` | `900` | Obergrenze der Login-Sperre in Sekunden |
| `PANEL_SECRET` | leer | Session-Schlüssel; fester Wert empfohlen (leer = zufällig je Start, Sessions werden dann ungültig) |
| `PANEL_SYNC_SECRET` | `PANEL_SECRET` | Gemeinsames Geheimnis beider HA-Nodes für den automatischen Panel-Abgleich (HMAC). Auf beiden Nodes denselben Wert setzen; leer = kein Abgleich (fail-closed) |
| `PANEL_COOKIE_SECURE` | `0` | `1` hinter HTTPS-Proxy |
| `LOG_LEVEL` | `INFO` | Logstufe |
| `AWG_LIST` | `/config/clients.list` | Geräteliste im Container |
| `PANEL_DATA` | Verzeichnis von `AWG_LIST` | Datenverzeichnis im Container |
| `PANEL_DB` | `<PANEL_DATA>/panel.db` | SQLite-Datei im Container |
| `PANEL_TUNNEL_CONF` | `<PANEL_DATA>/awglan.conf` | Tunnelkonfiguration im Container |
| `WG_QUICK_USERSPACE_IMPLEMENTATION` | leer | Pfad zu `amneziawg-go` (liegt im Image unter `/usr/local/bin`) für Hosts ohne Kernelmodul |
| `AWG_HA_SOCKET` | `/run/awg-ha-panel/agent.sock` | Unix-Socket des HA-Host-Agenten (in Compose gesetzt) |
| `AWG_HA_CONFIG_DIR` | `/config/ha` | Ziel für `node.json`/`cluster.json`; Compose bindet es auf `/etc/awg-lan-panel-ha` |
| `AWG_HA_TIMEOUT` | `5` | Zeitlimit in Sekunden für HA-Agent-Aufrufe |

Die Daten liegen in `/config` (Bind-Mount `./config`). Die alten Variablen
`PANEL_USER`/`PANEL_PASS` werden nicht mehr verwendet.

## Betrieb und Datenmengen

- Gezählt wird nur weitergeleiteter IPv4-Verkehr der ausgewählten Geräte.
  Download = Transport vom Tunnel zum LAN-Gerät; Upload = umgekehrt.
- Die Kernelzähler stehen in der eigenen Kette `AWG_LAN_ACCT`, vor den
  ACCEPT-Regeln. Alle 30 Sekunden wird die Differenz in die SQLite-Tabelle
  `traffic` als Tageswert geschrieben. Anzeige summiert Kalendertage in
  `Europe/Berlin` (einstellbar); 7/30 Tage schließen heute ein.
- Neustart-/Absturzsicher: gespeicherte Summen und die zuletzt gelesene
  Rohzähler-Baseline (`counter_state`) bleiben. Bei einem Neustart wird nur die
  Differenz ergänzt, nie der bereits gespeicherte Betrag erneut. Bei einem harten
  Absturz können die letzten Sekunden seit der letzten Probe fehlen. Beim
  Neustart werden noch vorhandene Kernelzähler zuerst verbucht, danach die
  Regeln neu aufgebaut.
- Wird ein Gerät entfernt, bleibt seine Historie in `traffic`. Wird dieselbe IP
  wieder hinzugefügt, erscheinen die alten Summen wieder.
- „Reparieren“ setzt Verbindungsdaten des Geräts zurück und wendet die Regeln
  neu an. Zusätzlich prüft das Panel bei jeder Zählerprobe (alle 30 s)
  `ip_forward`, NAT-Regeln, `ip rule`s, Tabellenrouten und die Zählerkette und
  wendet die Regeln bei Bedarf automatisch neu an. Fällt der Tunnel weg
  (Interface verschwindet), versucht das Panel höchstens einmal pro Minute,
  ihn neu aufzubauen; `/healthz` meldet 503, sobald ein zuvor erfolgreich
  aufgebauter Tunnel verloren geht – der Docker-Healthcheck startet den
  Container dann neu.

## Sicherheit

- Basic Auth wurde durch eine Session-Anmeldung mit gehashten Passwörtern
  (PBKDF2), CSRF-Token, `HttpOnly`/`SameSite=Strict`-Cookie ersetzt.
- HTML-Escaping für Hostnamen, Status und gespeicherte Werte; CSP,
  `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, `Cache-Control: no-store`.
- Container: read-only Root-Dateisystem, `cap_drop: ALL` + nur `NET_ADMIN`,
  `no-new-privileges`, tmpfs `/tmp` und `/run`, Log-Rotation.
- **`admin/admin` ist nur für das lokale LAN gedacht.** Das Panel hat
  weitreichende Netzwerkrechte; ein eigenes Passwort in den Einstellungen ist
  dringend empfohlen. Kein Internet-Portforwarding auf Port 8080.
- Das Datenverzeichnis muss dem Container-Root gehören (`chown 0:0 config`),
  weil `cap_drop: ALL` auch `DAC_OVERRIDE` entfernt. Compose legt ein neues
  Verzeichnis normalerweise selbst als Root an.

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

Die Tests decken u. a. ab: echte `awg-router`-Konfigurationsstruktur und
Parser, Sicherheitsfilter, Schlüsseldatei, Login `admin/admin`, optionale
Passwortänderung, CSRF, Client-Konfigurationsseite, Tages-/7-/30-Gesamtsummen,
Zählerdifferenzen, Tunnel-Rollback, Text- und Datei-Upload sowie die erzeugten
Routing-/Zählerbefehle. Die HA-Erweiterung ist durch `tests_ha/` und
`tests/test_ha_panel.py` abgedeckt. Die Testsuite mockt die externen
Netzwerkbefehle.
Zusätzlich wurde das Image in einem isolierten Bridge-Netzwerk mit einer
Dummy-`.conf` getestet: `awg-quick` legte `awglan` an, Tabellen-Route,
LAN-Ausnahme, `ip rule` und iptables-Zählerkette wurden geprüft.

## GitHub Actions

- [`CI`](.github/workflows/tests.yml) führt die Testsuite bei Pushes auf
  `main` und bei Pull Requests auf Python 3.12 und 3.14 aus.
- [`Docker image`](.github/workflows/docker-image.yml) baut das
  `linux/amd64`-Image bei Pull Requests und Pushes auf `main`, ohne es zu
  veröffentlichen. Ein Versions-Tag wie `v2.3.0` veröffentlicht den passenden
  Image-Tag auf Docker Hub und aktualisiert `latest` für stabile Versionen.
- Der Docker-Workflow kann auch manuell gestartet werden. Standardmäßig baut
  er nur; mit `publish=true` und einem Docker-`tag` veröffentlicht er genau
  diesen Tag.
- Zum Veröffentlichen werden die Repository-Secrets `DOCKERHUB_USERNAME` und
  `DOCKERHUB_TOKEN` verwendet. Das Token ist ein Docker-Hub-Zugriffstoken mit
  `repo:write`.

## Backup und Wiederherstellung

Das Datenverzeichnis `./config` enthält `panel.db`, `awglan.conf` (Rechte
`0600`) und die lesbare `clients.list`. Es enthält den Tunnel-PrivateKey und
Nutzungsdaten und sollte nur geschützt gesichert werden.

Für eine Wiederherstellung den Container stoppen, den Inhalt von `config/`
zurückspielen, `sudo chown 0:0 config` setzen und mit `docker compose up -d`
starten.

## Lizenz

[MIT](LICENSE)
