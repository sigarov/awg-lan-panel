# Änderungen – AWG LAN Panel 2.3.0

## 2.3.0 – Eigene Gerätenamen mit HA-Abgleich

Docker-Image: `sigarov/awg-lan-panel:2.3.0` und `latest` (amd64/arm64),
Digest `sha256:2a34a2f9cc172af8ead3408eb879bf39d78e6e1b93048bf758adaf74516b09d3`.

- **Eigene Gerätenamen:** In der Hostname-Spalte der Geräteseite lässt sich pro
  Gerät ein Anzeigename eintragen (max. 64 Zeichen nach Trim, Unicode und
  Leerzeichen erlaubt, Steuerzeichen/Zeilenumbrüche abgelehnt, doppelte Namen
  erlaubt). Leer löscht die Überschreibung und fällt auf Reverse-DNS zurück;
  der Name ist reine Anzeige und beeinflusst Routing, Tunnel und
  Client-Konfiguration nicht. Der 60-s-Auto-Refresh pausiert beim Bearbeiten.
- **HA-Synchronisation (Option B):** Gerätenamen stehen als optionales Feld
  `device_names` in `ClusterConfig` (`node.json`/`cluster.json`), werden mit
  der Geräteliste zusammen in genau einer Revision geändert und über
  `POST /ha/sync` (HMAC-signiert) zwischen beiden Panels abgeglichen. Alte
  Payloads ohne Feld bleiben lesbar; Übernahme in die Datenbank, Peer-Paket-
  Import und `form_to_settings` berücksichtigen die Namen. Der Host-Agent
  übernimmt reine Namensänderungen ohne Health-Reset und ohne
  Keepalived-/Routing-Neuanwendung. Entfernen eines Geräts löscht auch seinen
  Namen (Rollback stellt ihn wieder her); Waisen werden ignoriert.
- **Datenbank:** neue Tabelle `device_names(ip TEXT PRIMARY KEY, name TEXT NOT
  NULL)` (nur `CREATE TABLE IF NOT EXISTS`, keine Migration nötig).
- **Hinweis Rollout:** Vor dem ersten nichtleeren Namen müssen Agent und Panel
  auf beiden Nodes aktualisiert werden (Agent zuerst); alte Agenten/Reader
  lehnen das neue Feld ab, sobald es nichtleer ist.

## 2.2.3 – Sync-Härtung, Tunnel-Überwachung, Agent-Verfeinerung

Docker-Image: `sigarov/awg-lan-panel:2.2.3` und `latest` (amd64/arm64),
Digest `sha256:c5669919b9b5bdceb95a6af2497edc495b9f7451b919328f4cc6eba22b5f640a`.

- **`/ha/sync` integritätsgeschützt:** Der Payload trägt die volle
  Cluster-Konfiguration und ist mit einem HMAC über `PANEL_SYNC_SECRET`
  (Fallback `PANEL_SECRET`) signiert; Zeitstempelfenster (60 s) und
  Anfrage-Drossel pro Absender-IP begrenzen Replay/DoS. Ohne gemeinsames
  Secret wird nicht synchronisiert (fail-closed); die Absender-IP ist keine
  Identität mehr (funktioniert auch hinter Docker-Port-Mappings). Übernommen
  wird nur ein strikt größerer Stand (Revision, Geräteliste) – gleichzeitige
  Änderungen auf beiden Nodes können sich nicht mehr gegenseitig blockieren,
  und gleiche Gerätelisten mit höherer Revision werden nachgezogen (keine
  dauerhafte „nicht synchron“-Drift). Node-/Peer-/VIP-/Netz-/
  Broadcast-Adressen und Duplikate werden vor jeder Regeländerung abgelehnt
  (Längengrenze 1024).
- **Tunnel-Überwachung:** Der Sampler baut einen verlorenen Tunnel höchstens
  einmal pro Minute automatisch neu auf; `/healthz` antwortet mit 503, sobald
  ein zuvor erfolgreich aufgebauter Tunnel fehlt (Docker-Healthcheck startet
  den Container neu, ohne Start-Restart-Schleife beim ersten Aufbau).
- **Agent:** Keepalived-`apply()`-Aufrufe (Tick-Retry und Kommando-API)
  laufen über ein eigenes Installer-Lock mit konsistentem Konfig-Schnappschuss
  und – auch bei Konfigurationswechsel – außerhalb des Haupt-Locks; Probe und
  IPC bleiben während `systemctl`/`config-test` bedienbar. Health wird bei
  einer neuen Cluster-Revision nur noch bei probe-relevanten Änderungen
  zurückgesetzt (reine Geräteliste-/VIP-Änderungen geben die VIP nicht mehr
  ohne Ausfallgrund ab). Der Konfig-Watch bezieht die Inode ein
  (Backup-Restore mit gleicher mtime+Größe wird erkannt);
  `state.json` wird bei Probe-Runden höchstens alle 5 s geschrieben.
- **Panel:** Geräte-Validierung lehnt Netzwerk-/Broadcast-Adressen auch ohne
  `PANEL_ALLOWED_NET` und Node-/Peer-/VIP-Adressen immer ab (kein Lockout
  durch den eigenen Host als Gerät). Die Client-Konfigurationsseite zeigt im
  HA-Betrieb die VIP als Gateway. Reverse-DNS läuft für alle Geräte parallel;
  `panel.db`/WAL/SHM werden 0600 angelegt; `add`/`del` fangen Datenbankfehler
  als Meldung ab; `PANEL_BIND_ADDR` wird validiert; Endpoint-Hostnamen mit
  nackten Doppelpunkten werden abgelehnt; die HA-Zeitanzeige nutzt den
  Zeitzonen-Cache.
- **HA-Bausteine:** `has_probe_rule` prüft auch die Priorität; `ha.notify`
  validiert den Instanznamen; `parse_peer_bundle` begrenzt die Größe (1 MiB)
  und lehnt doppelte JSON-Schlüssel ab; `ha.ctl status` zeigt die letzte
  Probe als lesbaren Zeitstempel; interne Fehlerdetails gehen nicht mehr an
  den Peer.
- **CI/Probe:** GitHub-Release-Job (Notes aus dem CHANGELOG) beim Tag-Push,
  Dependabot für pip und Actions, Smoke-Test zusätzlich mit
  `PANEL_PORT=18080`, concurrency-Gruppe in `tests.yml`, E2E-Projektname pro
  Lauf überschreibbar, Health-Container mit Readiness-Check, `VIP_TIMEOUT`
  skalierbar, `compose up` im try-Block und explizite `ProbeFailure` statt
  nacktem `assert` in `run_e2e.py`. Das offline Probe-Ziel der E2E nutzt
  jetzt den Hostnamen `health.test` (per `extra_hosts` auf den lokalen
  Health-Container) statt einer privaten IPv4 – der Cluster-Validator lehnt
  private IP-Literale in Probe-URLs ab, wodurch die E2E-Container zuvor
  beim Start terminierten (CI-Lauf 52388241833).

## 2.2.2 – Userspace-Tunnel, Agent-Härtung, automatischer Panel-Abgleich

- **Login-Härtung:** Das `next`-Ziel nach erfolgreicher Anmeldung wird nur noch
  als lokaler Pfad akzeptiert (Backslash-, protokoll- und
  hostbezogene Ziele werden verworfen). Fehlversuche sperren die Kombination
  aus Client-IP und Benutzername mit exponentiell wachsender Wartezeit
  (`PANEL_LOGIN_MAX_FAILURES`, `PANEL_LOGIN_LOCKOUT`,
  `PANEL_LOGIN_LOCKOUT_MAX`); der blockierende `sleep` im Request entfällt,
  Waitress läuft mit `PANEL_THREADS` (Standard 8) Threads. Bei unbekanntem
  Benutzernamen wird ein Dummy-Hash geprüft, um die Antwortzeit anzugleichen.
- **IPv4-only:** `validate_conf` entfernt IPv6-Einträge aus `AllowedIPs`
  (z. B. `::/0`); bleibt keine IPv4-Angabe übrig oder ist ein Eintrag
  ungültig, wird die Konfiguration abgelehnt.
- **HA-Rollback:** `ha/config` und `ha/import` merken sich den Zustand von
  `node.json`/`cluster.json` und stellen ihn bei Datei- oder Datenbankfehlern
  exakt wieder her – auch im Datei-Quelle-Fall (ohne DB-Einstellung) und wenn
  vorher noch keine Dateien existierten.
- **HA-Socket-Defaults vereinheitlicht:** Agent, `ha.ctl` und Unit verwenden
  standardmäßig `/run/awg-ha-panel/agent.sock`.
- **Robustheit Probe/DNS:** Der Probe-Worker (`ha.probe_exec`) wird nach
  jeweils drei DNS-Zeitüberschreitungen (`max_dns_timeouts`) stillgelegt und
  beim nächsten Aufruf neu gestartet, damit hängende `getaddrinfo`-Threads
  nicht akkumulieren. Der DNS-Thread startet nur noch mit verbleibendem
  Zeitbudget.
- **Überlange Keepalived-Ereigniszeilen:** `read_role_events` verwirft Zeilen
  über 1 MiB bis zum nächsten Zeilenende und rückt den Offset vor, statt
  dauerhaft zu blockieren.
- **IPC-Socket-Übernahme:** `IpcServer.start_listening` übernimmt einen
  vorhandenen Socket nur, wenn er verwaist ist (Instanz-Lock per `flock` plus
  Verbindungstest); ein laufender Agent wird nicht mehr verdrängt. `stop`
  entfernt nur selbst gebundene Sockets.
- **Konfig-Duplikate:** `validate_conf` lehnt doppelte Felder innerhalb eines
  Abschnitts (case-insensitiv) ab; bewusst verworfene Interface-Felder wie
  `PostUp` dürfen weiterhin mehrfach vorkommen.
- **Reverse-DNS mit Limit:** `hostname()` löst mit 0,5 s Zeitlimit auf und
  cacht Erfolge 5 Minuten, Fehlschläge 1 Minute – kein blockierender Lookup
  je Gerät und Seitenaufruf mehr.
- **Subprozess-Timeout im Panel:** `sh()` beendet `ip`/`iptables`/`awg`-Aufrufe
  nach 15 s (optionales `timeout`) und meldet Code 124 statt zu hängen.
- **Supply Chain gepinnt:** Das `Dockerfile` verwendet
  `ubuntu:26.04@sha256:a8417def…` (Multi-Arch-Index) und bindet
  `amneziawg-tools` an die PPA-Version
  `1.0.20210914-0~202609140833+ee0f0a9~ubuntu26.04.1`.
- **Panel-Port konfigurierbar:** `PANEL_PORT` (Standard `8080`) steuert den
  Waitress-Listener und den Container-Healthcheck; Compose, `.env.example`
  und README sind ergänzt.
- **Konsistenz/Pflege:** Gemeinsame Helfer für doppelte JSON-Schlüssel,
  Epoch-/Zahlenvalidierung und Fehlermeldungskürzung liegen in
  `ha/common.py`. Das irreführende `ha.__version__` (0.2.0) ist entfernt,
  `VipPool` ist ausdrücklich als vorbereiteter Baustein markiert, und die
  Zeitzone wird gecacht (weniger SQLite-Verbindungen in
  `traffic_for`/`local_today`). Der veraltete Probe-Docstring und ein toter
  `finally`-Zweig in `keepalived.py` sind bereinigt.
- **Tests:** Unit-Tests für alle Punkte ergänzt (A1–A3, B1, C2 sowie A4–A7,
  B2–B4 und C1/C3–C6/B5).
- **Userspace-Tunnel ohne Start-Hang:** `awg-quick up` wird nicht mehr mit
  abgegriffenen Pipes ausgeführt – ein Userspace-`amneziawg-go`, das die
  Ausgabe erbt, kann den Start nicht mehr blockieren. Das Binary
  `amneziawg-go` (aus gepinntem Quell-Tag gebaut) liegt jetzt im Image;
  `WG_QUICK_USERSPACE_IMPLEMENTATION` wird beim Tunnelstart geprüft.
- **Agent-Härtung:** Schreibfehler im Tick (z. B. volles `/run`-tmpfs) beenden
  den Agenten nicht mehr; `ip`/`keepalived`-Aufrufe laufen außerhalb des
  globalen Locks und werden bei Zeitüberschreitung samt Prozessgruppe
  beendet. Bei einem Reload-Fehler stellt der Installer die vorherige,
  live validierte Keepalived-Konfiguration wieder her und testet auch die
  unveränderte Datei vor `ensure_running`. Das IPC-Verzeichnis wird explizit
  0700 angelegt; stirbt der IPC-Server, beendet sich der Agent (systemd
  startet neu) statt unsteuerbar weiterzulaufen.
- **Panel-Prüfungen:** Endpoint-Ports werden auf 1–65535 begrenzt, schwache
  Standardpasswörter beim Ändern abgelehnt, `PANEL_BIND_ADDR` steuert die
  Lauschadresse. Die Regelprüfung liest einmal `iptables-save` statt 1+2N
  `iptables -C`-Aufrufen (kein minutenlanges Blockieren von STATE_LOCK).
- **HA-Dateipflege:** `role-events.jsonl` rotiert bei 1 MiB; der Agent parst
  `node.json`/`cluster.json` nur noch bei geänderten Dateien;
  `PROBE_RESULT_KEYS` ist eine gemeinsame Konstante.
- **Automatischer Zwei-Panel-Abgleich:** Änderungen an der Geräteliste oder
  der HA-Konfiguration werden der Gegen-Node über `POST /ha/sync`
  mitgeteilt (Absender-IP + Cluster-ID geprüft, best effort). Die Gegen-Node
  übernimmt eine neuere Geräteliste samt Regeln und Revision automatisch.
- **VIP-Vorschläge:** Optionaler VIP-Pool (von/bis) im HA-Formular liefert
  Auswahlvorschläge für die VIP (bisher nur Modell, jetzt angebunden).
- **CI/Docker:** Multi-Arch-Build (amd64/arm64) mit SBOM und Provenance,
  Smoke-Test des Images vor jedem Push, SHA-gepinnte Actions und
  pytest-Lauf auch für Tags. Die `probe-docker`-Prüfung (Konfigtest,
  Ein-Node- und Zwei-Node-E2E mit `auto_return` 0 **und** 1) läuft als
  eigener CI-Job mit offline-fähigem Probe-Ziel; Harness-Basis und
  Keepalived sind gepinnt.
- **Doku:** Umgebungsvariablen (`AWG_LIST`, `PANEL_DATA`, `PANEL_DB`,
  `PANEL_TUNNEL_CONF`, `PANEL_BIND_ADDR`, `WG_QUICK_USERSPACE_IMPLEMENTATION`)
  in `.env.example` und beiden READMEs ergänzt; fester `PANEL_SECRET`
  ausdrücklich empfohlen.
- **Docker-Image:** `sigarov/awg-lan-panel:2.2.2` und `latest` enthalten
  diesen Stand (amd64/arm64). Digest:
  `sha256:a66692f9c5c8f630186130c980eb4a8f8b6914fa558a6d6b942753d07b72ef9c`.

## 2.2.1 – Weniger CPU-Last, VM-Betrieb dokumentiert

- **HA-Probe als dauerhafter Worker:** `ha/probe_exec --loop` bleibt als ein
  killbarer Python-Prozess am Leben, statt für jede Healthcheck-Probe einen
  neuen Prozess zu starten. Der SSL-Kontext wird einmal je Prozess geladen;
  nach Timeout oder Protokollfehler startet der Agent den Worker neu, beim
  Beenden wird er sauber geschlossen. Auf dem physischen Testhost sank die
  CPU-Last des HA-Agenten von ca. 33 % auf ca. 3 % eines Kerns.
- **Speed-Poll nur bei geöffneter Geräteseite:** Der dauerhafte
  `speed_loop`-Thread entfällt; `/api/speed` stößt die gedrosselte Messung
  (weiterhin höchstens einmal pro `SPEED_INTERVAL`) nur bei Bedarf an, und
  `/speed.js` verwendet `SPEED_INTERVAL` als Aktualisierungsintervall. Im
  Leerlauf ohne offene Seite läuft kein `iptables-save` für die
  Geschwindigkeitsanzeige mehr (Panel-Container auf dem Testhost ca. 3 % → ca.
  1,3 % eines Kerns; der Rest ist der 30-s-Sampler für Verkehrsmengen und
  Regelprüfung).
- **VM-Betrieb dokumentiert:** Das Panel läuft auf einem physischen Linux-Host
  genauso wie in einer Linux-VM (z. B. Ubuntu 26.04 unter Proxmox, Unraid, KVM,
  ESXi oder Hyper-V) mit gebrückter Netzwerkkarte und passendem
  `amneziawg`-Kernelmodul für den Gast-Kernel (z. B. per DKMS). Kein Betrieb
  in Docker Desktop auf Windows/macOS. Die READMEs (EN/DE) und
  `ha/deploy/README.md` wurden entsprechend ergänzt.
- **HA-Abnahme aktualisiert:** Zwei-Node-Failover zwischen physischem
  Ubuntu-26.04-Host und Ubuntu-26.04-VM live bestätigt (Wartungswechsel,
  Agent-Stopp/-Start, Neustart, Preemption mit `auto_return=true`);
  `auto_return=false` im realen Zwei-Node-Betrieb und
  Paketverlust-/Timing-Tests bleiben offen.
- **Tests:** Auf Windows `364 passed, 2 skipped` (AF_UNIX-Tests); CI unter
  Linux mit Python 3.12 und 3.14.
- **Docker-Image:** `sigarov/awg-lan-panel:2.2.1` und `latest` enthalten diesen
  Stand; `compose.yaml` verwendet 2.2.1. Digest von `2.2.1` und `latest`:
  `sha256:6962fe4dc037078609f755a1f2f7fbe8d4ffda9f0627c79a163f8545c3128253`.

## 2.2.0 – Hochverfügbarkeit (HA)

- **Host-Agent** (`ha/`): systemd-Dienst, Keepalived-Instanz mit gewichteten
  Track-Dateien für Health, Haltebonus (`auto_return=false`) und Inhibit
  (deaktiviert/Wartung/manueller Wechsel), HTTPS-Probe durch den Tunnel,
  idempotente Policy-Regel, Unix-Socket-IPC, CLI `python -m ha.ctl` und
  persistenter Zustand.
- **Panel-Anbindung:** Seite „HA“ mit Status und Aktionen (`enable`, `disable`,
  `maintenance`, `switch`, `reload`, `probe_now`), HA-Konfiguration für beide
  Nodes und Cluster, Peer-Paket-Export/-Import sowie Geräte-Revision bei
  `/add` und `/del`.
- **Docker-Probe** (`probe-docker/`) mit Keepalived 2.2.7: Ein-Node- und
  Zwei-Container-E2E (Failover, manueller Wechsel, Health-Ausfall, Wartung,
  disable/enable, Neustart) bestanden. `track_file` ersetzt das veraltete
  `vrrp_track_file` (Keepalived 2.3.4).
- **Reale Host-Abnahme (eine Node):** Ubuntu 26.04.1 LTS, Keepalived 2.3.4,
  echter `awglan`-Tunnel, HTTPS-Probe (HTTP 204), VIP, `auto_return` an/aus,
  Wartung, disable/enable, Wechsel, reload/probe_now, Geräte-Revision sowie
  Agent- und Host-Neustart (2×) bestätigt. Beim Boot muss
  `keepalived.service` deaktiviert sein; der Agent startet Keepalived erst,
  nachdem die Track-Dateien existieren.
- **Docker-Image:** `sigarov/awg-lan-panel:2.2.0` und `latest` enthalten `ha/`;
  `compose.yaml` nutzt 2.2.0 und bringt die HA-Bind-Mounts sowie
  `AWG_HA_SOCKET`/`AWG_HA_CONFIG_DIR` mit. Digest von `2.2.0` und `latest`:
  `sha256:812c88b73f30a6a5ab63c383c28b1f0deb08a4241523ccb5e3f3c6e21367a8c3`.
- **Tests:** 358 Tests gesammelt; `356 passed, 2 skipped` auf Windows bzw.
  `357 passed, 1 skipped` auf Linux (AF_UNIX-Tests). Die CI führt die gesamte
  Suite inklusive der HA-Tests aus. Die selbstsignierten TLS-Fixtures der
  Probe-Tests (`tests_ha/fixtures/`) sind eingecheckt; ohne sie fehlten sie
  in GitHub Actions und drei HTTPS-Tests schlugen fehl.
- **Offen:** echte Zwei-Node-Matrix mit zwei realen Hosts, automatischer
  Geräte-/Revisionsabgleich zweier Panels, Paketverlust-/Timing-Tests.

## GitHub Actions und automatischer Docker-Build

- CI-Badge oben in `README.md` und `README.de.md` ergänzt: Es zeigt den Status
  des Test-Workflows und verlinkt zur Actions-Seite. Der Workflow heißt in
  GitHub Actions jetzt `CI` (die Datei bleibt `.github/workflows/tests.yml`).
- `.github/workflows/tests.yml` ergänzt: führt pytest auf Python 3.12 und 3.14
  bei Pushes auf `main` und bei Pull Requests aus.
- `.github/workflows/docker-image.yml` ergänzt: baut das `linux/amd64`-Image
  bei Pull Requests und Pushes auf `main`, ohne es zu veröffentlichen.
  Ein Versions-Tag `vX.Y.Z` veröffentlicht den passenden Tag und `latest`
  (nur stabile Versionen) auf Docker Hub.
- Manueller Start des Docker-Workflows mit `publish=true` und `tag` baut und
  veröffentlicht genau diesen Tag.
- Repository-Secrets `DOCKERHUB_USERNAME` und `DOCKERHUB_TOKEN` eingerichtet
  (Docker-Hub-Zugriffstoken mit `repo:write`).
- Verifiziert: Tests auf Python 3.12 und 3.14 bestanden; Docker-Build auf
  `main` bestanden; manueller Publish mit einem temporären Test-Tag
  erfolgreich, der Test-Tag danach wieder entfernt. `latest` und `2.1.2`
  blieben unverändert.

## Dokumentation aufgeteilt und bereinigt

- `README.md` ist jetzt die englische Hauptdokumentation und dient zugleich als
  Beschreibung des Docker-Hub-Repositories.
- Die deutsche Fassung liegt unter `README.de.md`.
- Hostspezifische Betriebs- und Rollback-Notizen wurden aus dem öffentlichen
  Quellstand entfernt und liegen getrennt außerhalb des Repositories.
- Die bisherige separate `DOCKER_HUB.md` entfällt; die Docker-Hub-Beschreibung
  wurde auf den neuen Stand gebracht und wird aus `README.md` gepflegt.
- MIT-Lizenz ergänzt (`LICENSE`).
- `.gitignore` und `.dockerignore` schließen jetzt auch `.env.*`-Varianten
  (außer `.env.example`), Tunnel-Konfigurationen, Schlüsseldateien, Datenbanken
  und Logdateien ein.

## GitHub-Veröffentlichung

- Quellcode unter <https://github.com/sigarov/awg-lan-panel> veröffentlicht
  (Branch `main`, Tag `v2.1.2`).
- GitHub-Repository-Beschreibung, Homepage und Themen gesetzt.
- Die Docker-Hub-Beschreibung verlinkt auf das GitHub-Repository. Das native
  Feld „Source Repository“ bei Docker Hub bleibt ohne verbundenen
  Automated-Build nicht setzbar.

## Docker-Hub-Veröffentlichung

- Image `sigarov/awg-lan-panel:2.1.2` und `latest` veröffentlicht
  (Digest `sha256:cfc829d3b1348b2f038fcc718d0a951c5cf511e953ffe27c20f55fdab0b49ac0`).
- `compose.yaml` nutzt jetzt das Docker-Hub-Image statt eines lokalen Builds.
- Alte Tags `1.0.0`–`1.0.3` bleiben unverändert.
- Öffentliche Repository-Übersicht unter Docker Hub veröffentlicht
  (heute Bestandteil von `README.md`): Installation, Voraussetzungen,
  Funktionen, Sicherheit.

## 2.1.2 – Spaltenkopf und Zeitraumwerte ausgerichtet

- Alle Spaltenüberschriften stehen auf derselben Grundlinie; das Dropdown
  bleibt oberhalb von „Zeitraum“.
- „Zeitraum“ und die zugehörigen Datenwerte sind jetzt mittig in der Spalte
  ausgerichtet.

## 2.1.1 – Zeitraum-Kopfzeile aufgeräumt

- Dropdown steht jetzt über der Beschriftung „Zeitraum“ und ist breit genug
  für „7 Tage“, „30 Tage“ und „Gesamt“.
- Button „Anzeigen“ entfernt; die Auswahl wird beim Ändern automatisch
  übernommen.

## 2.1.0 – Bedienoberfläche und Live-Geschwindigkeit

- Aktionen „Konfiguration“, „Reparieren“, „Entfernen“ stehen als Reihe unter
  der IP-Adresse statt rechts neben der Zeile.
- Entfernen ist zweistufig: erster Klick zeigt Warnung und Bestätigung,
  erst „Ja, entfernen“ löscht. „Abbrechen“ lässt alles unverändert.
- 7 Tage / 30 Tage / Gesamt sind zu einer Spalte mit einem gemeinsamen
  Dropdown zusammengefasst; „Heute“ bleibt separat. Auswahl per `?period=`.
- Aktuelle Geschwindigkeit pro Gerät ganz rechts: ↓ Download / ↑ Upload in
  Mbit/s, Messung alle 2 Sekunden über `/api/speed` und `/speed.js` ohne
  Neuladen der Seite. Datenmengen bleiben bei der 30-Sekunden-Messung.
- 31 Tests bestanden.

## neu

- **Tunnel / AWG Router:** `.conf` vom `awg-router` (Client „Ubuntu GW“) per
  Textfeld oder Datei-Upload; Validierung, sichere Ablage (0600), Aufbau von
  `awglan` als AmneziaWG-Client, Status, Neu verbinden, Trennen, Rollback.
- **Sichere Anmeldung:** Session-Login, Passwort gehasht, Erststart
  `admin/admin`, Benutzername/Passwort optional in den Einstellungen änderbar.
- **Einstellungsseite** mit Button in der Navigation.
- **Client-Konfiguration** pro Gerät: IP, Maske, Gateway, DNS, IPv6-Hinweis.
- **Verbrauchszähler** pro Gerät: heute, 7 Tage, 30 Tage, gesamt für Upload
  und Download; SQLite-Tageswerte, Messung alle 30 Sekunden.
- **LAN-Ausnahme** `192.168.10.0/24` direkt über `enp1s0`.
- **Verbindung reparieren** setzt Conntrack-Einträge des Geräts zurück und
  wendet Regeln neu an.
- **Automatische Regelprüfung** alle 30 Sekunden: `ip_forward`, NAT, `ip rule`s,
  Tabellenrouten und Zählerkette werden geprüft und bei Bedarf repariert.
- **Zähler-Baseline persistent** (`counter_state`): Ein Container-Neustart
  ergänzt nur die neue Differenz und zählt bereits gespeicherte Kernelwerte
  nicht erneut.
- Ubuntu-26.04-Image mit `amneziawg-tools` 3.1, `conntrack`, iptables,
  iproute2; weiterhin read-only, `cap_drop: ALL` + `NET_ADMIN`.
- 24 neue Tests; isolierter Integrationstest auf dem Ubuntu-Host bestanden.

## aus 1.0.3 übernommen/verbessert

- Nur gültige IPv4-Adressen, atomares Schreiben, CSRF, HTML-Escaping,
  Security-Header, Fehlerbehandlung, Rollback, Waitress, Healthcheck,
  idempotente iptables-Regeln.
- Alte `clients.list` wird beim ersten Start nach SQLite migriert und weiter
  als lesbare Sicherung geschrieben.
- Keine Umstellung mehr auf `pip`-Basissystem; Python 3.14 im Ubuntu-Image.

## Grenzen

- Automatische periodische Regelprüfung eingebaut (zusammen mit der
  Zählerprobe); der Button „Reparieren“ bleibt für gezielte Fälle vorhanden.
- Optionaler DNS-Leak-Schutz nicht aktiviert.
- Kein `vpn://`, keine mehreren Tunnelprofile, kein Serverbetrieb.
- Echte Umstellung des Tunnels auf dem Host erfolgt erst mit dem Speichern der
  richtigen `.conf` in der Weboberfläche.
