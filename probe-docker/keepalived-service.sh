#!/bin/sh
# Ersatz für "systemctl reload-or-restart keepalived" in der Docker-Probe
# (die Container haben kein systemd). Startet Keepalived im Hintergrund oder
# schickt SIGHUP an die laufende Instanz.
set -eu

BASE="${AWG_HA_PROBE_RUNTIME:?AWG_HA_PROBE_RUNTIME fehlt}"
PIDFILE="$BASE/keepalived.pid"
VRRP_PIDFILE="$BASE/keepalived_vrrp.pid"
CONF="$BASE/keepalived.conf"
LOG="$BASE/run/keepalived.log"

if [ -s "$PIDFILE" ]; then
    PID="$(cat "$PIDFILE" 2>/dev/null || true)"
    if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null \
        && tr '\0' ' ' < "/proc/$PID/cmdline" 2>/dev/null | grep -q keepalived; then
        kill -HUP "$PID"
        exit 0
    fi
fi

# Veraltete PID-Dateien (z. B. nach Container-Neustart mit neuer PID-Nummer):
# Keepalived prüft auch die PID-Datei des VRRP-Kindprozesses und würde sonst
# "daemon is already running" melden und sofort enden.
rm -f "$PIDFILE" "$VRRP_PIDFILE" /run/vrrp.pid

# Kein laufender Prozess: Keepalived im Hintergrund starten.
mkdir -p "$BASE/run"
keepalived -n -l -D -G -B -f "$CONF" -p "$PIDFILE" -r "$VRRP_PIDFILE" >> "$LOG" 2>&1 &
exit 0
