"""Panel-seitige HA-Anbindung: Einstellungen, Dateien und Peer-Paket.

``app.py`` nutzt diese Funktionen für die HA-Oberfläche. Das Modul kennt weder
Flask noch die Datenbank und lässt sich deshalb direkt testen. Validiert wird
ausschließlich mit den gemeinsamen Modellen aus :mod:`ha.model` – also mit
denselben Verträgen, die der Host-Agent beim Lesen der Dateien anwendet.

Die vom Panel gespeicherten Einstellungen enthalten beide Nodes (lokal und
Gegen-Node) sowie den Cluster. Auf Platte geschrieben werden daraus nur die
node-lokale ``node.json`` und die für beide Nodes identische ``cluster.json``.
Beide Dateien werden atomar ersetzt und nur dann neu geschrieben, wenn sich
ihr Inhalt ändert. Die Cluster-Revision steigt genau dann, wenn sich ein
Cluster-Feld (inklusive ``devices``) ändert – Node-Felder brauchen keine neue
Revision, weil der Agent den Knoten identisch weiterverwendet.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .agent import ConfigError, load_config_files
from .common import strict_object
from .fileutil import atomic_write_text
from .model import (
    ClusterConfig,
    NodeConfig,
    ProbeTarget,
    ValidationError,
    VipPool,
    new_cluster_id,
    new_node_id,
    validate_pair,
)

SETTINGS_SCHEMA = 1
PEER_BUNDLE_FORMAT = "awg-lan-panel-ha-peer-bundle"
PEER_BUNDLE_VERSION = 1
PEER_BUNDLE_MAX_BYTES = 1_048_576
CONFIG_FILE_MODE = 0o644

_PEER_BUNDLE_KEYS = {"format", "version", "local", "peer", "cluster"}


def _json_text(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def config_file_text(node: NodeConfig) -> str:
    return _json_text(node.to_dict())


def cluster_file_text(cluster: ClusterConfig) -> str:
    return _json_text(cluster.to_dict())


@dataclass(frozen=True)
class HaPanelSettings:
    """Was das Panel über die HA-Paarung weiß (Quelle für die Dateien)."""

    local: NodeConfig
    peer: NodeConfig
    cluster: ClusterConfig
    vip_pool: VipPool | None = None

    def __post_init__(self) -> None:
        validate_pair(self.local, self.peer, self.cluster)
        if self.vip_pool is not None and not isinstance(self.vip_pool, VipPool):
            raise ValidationError("vip_pool muss ein VipPool sein.")

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": SETTINGS_SCHEMA,
            "local": self.local.to_dict(),
            "peer": self.peer.to_dict(),
            "cluster": self.cluster.to_dict(),
        }
        if self.vip_pool is not None:
            result["vip_pool"] = self.vip_pool.to_dict()
        return result

    def to_json(self) -> str:
        return _json_text(self.to_dict())

    @classmethod
    def from_dict(cls, raw: Any) -> "HaPanelSettings":
        if not isinstance(raw, Mapping):
            raise ValidationError("HA-Einstellungen: JSON-Objekt erwartet.")
        present = set(raw)
        missing = {"local", "peer", "cluster"} - present
        if missing:
            raise ValidationError(
                "HA-Einstellungen: fehlende Felder: " + ", ".join(sorted(missing))
            )
        unknown = present - {"schema_version", "local", "peer", "cluster", "vip_pool"}
        if unknown:
            raise ValidationError(
                "HA-Einstellungen: unbekannte Felder: " + ", ".join(sorted(unknown))
            )
        version = raw.get("schema_version", SETTINGS_SCHEMA)
        if isinstance(version, bool) or version != SETTINGS_SCHEMA:
            raise ValidationError("HA-Einstellungen: unbekannte schema_version.")
        local = NodeConfig.from_dict(raw["local"])
        peer = NodeConfig.from_dict(raw["peer"])
        cluster = ClusterConfig.from_dict(raw["cluster"])
        pool_raw = raw.get("vip_pool")
        try:
            vip_pool = VipPool.from_dict(pool_raw) if pool_raw is not None else None
        except ValidationError as exc:
            raise ValidationError(f"HA-Einstellungen, vip_pool: {exc}") from None
        return cls(local=local, peer=peer, cluster=cluster, vip_pool=vip_pool)

    @classmethod
    def from_json(cls, text: str | bytes) -> "HaPanelSettings":
        if isinstance(text, bytes):
            try:
                text = text.decode("utf-8")
            except UnicodeDecodeError:
                raise ValidationError("HA-Einstellungen: ungültiges UTF-8.") from None
        if not isinstance(text, str):
            raise ValidationError("HA-Einstellungen: Text erwartet.")
        try:
            raw = json.loads(text)
        except (ValueError, TypeError) as exc:
            raise ValidationError(f"HA-Einstellungen: ungültiges JSON: {exc}") from None
        return cls.from_dict(raw)


# --------------------------------------------------------------------------
# Formularwerte (flache Zeichenketten, direkt für Jinja/HTML)
# --------------------------------------------------------------------------

def _node_values(prefix: str, node: NodeConfig) -> dict[str, str]:
    return {
        f"{prefix}_node_id": node.node_id,
        f"{prefix}_physical_ip": node.physical_ip,
        f"{prefix}_lan_interface": node.lan_interface,
        f"{prefix}_tunnel_interface": node.tunnel_interface,
        f"{prefix}_tunnel_file": node.tunnel_file,
        f"{prefix}_base_priority": str(node.base_priority),
        f"{prefix}_lan_cidr": node.lan_cidr,
    }


def _probe_targets_text(targets: Sequence[ProbeTarget]) -> str:
    lines = []
    for target in targets:
        if target.expect_contains is None:
            lines.append(target.url)
        else:
            lines.append(f"{target.url} | {target.expect_contains}")
    return "\n".join(lines)


def _cluster_values(cluster: ClusterConfig) -> dict[str, str]:
    return {
        "cluster_id": cluster.cluster_id,
        "vip": cluster.vip,
        "vrid": str(cluster.vrid),
        "probe_targets": _probe_targets_text(cluster.probe_targets),
        "probe_interval": str(cluster.probe_interval),
        "probe_timeout": str(cluster.probe_timeout),
        "probe_fall": str(cluster.probe_fall),
        "probe_rise": str(cluster.probe_rise),
        "advert_int": str(cluster.advert_int),
        "switch_hold_seconds": str(cluster.switch_hold_seconds),
        "auto_return": "1" if cluster.auto_return else "",
        "expected_revision": str(cluster.revision),
    }


def _vip_pool_values(pool: VipPool | None) -> dict[str, str]:
    if pool is None:
        return {"vip_pool_start": "", "vip_pool_end": ""}
    return {"vip_pool_start": pool.start, "vip_pool_end": pool.end}


def form_values(settings: HaPanelSettings) -> dict[str, str]:
    """Formularwerte für gespeicherte Einstellungen."""
    values = _node_values("local", settings.local)
    values.update(_cluster_values(settings.cluster))
    values.update(_node_values("peer", settings.peer))
    values.update(_vip_pool_values(settings.vip_pool))
    return values


def form_values_from_files(node: NodeConfig, cluster: ClusterConfig) -> dict[str, str]:
    """Formularwerte, wenn nur die Agent-Dateien existieren (noch keine DB-Daten).

    Die Gegen-Node ist aus der lokalen ``node.json`` nur mit IP und Node-ID
    bekannt. Die übrigen Gegen-Node-Felder werden mit den lokalen Werten
    vorbelegt und müssen vor dem Speichern geprüft werden.
    """
    values = _node_values("local", node)
    values.update(_cluster_values(cluster))
    values.update(
        {
            "peer_node_id": node.peer_node_id or "",
            "peer_physical_ip": node.peer_ip or "",
            "peer_lan_interface": node.lan_interface,
            "peer_tunnel_interface": node.tunnel_interface,
            "peer_tunnel_file": node.tunnel_file,
            "peer_base_priority": str(150 if node.base_priority != 150 else 100),
            "peer_lan_cidr": node.lan_cidr,
        }
    )
    values.update(_vip_pool_values(None))
    return values


def default_form_values(
    *,
    lan_interface: str = "",
    tunnel_interface: str = "",
    tunnel_file: str = "",
    lan_cidr: str = "",
    probe_url: str = "https://www.google.com/generate_204",
) -> dict[str, str]:
    """Vorbelegung für eine noch nicht konfigurierte Paarung."""
    return {
        "local_node_id": "",
        "local_physical_ip": "",
        "local_lan_interface": lan_interface,
        "local_tunnel_interface": tunnel_interface,
        "local_tunnel_file": tunnel_file,
        "local_base_priority": "150",
        "local_lan_cidr": lan_cidr,
        "peer_node_id": "",
        "peer_physical_ip": "",
        "peer_lan_interface": lan_interface,
        "peer_tunnel_interface": tunnel_interface,
        "peer_tunnel_file": tunnel_file,
        "peer_base_priority": "100",
        "peer_lan_cidr": lan_cidr,
        "cluster_id": "",
        "vip": "",
        "vrid": "51",
        "vip_pool_start": "",
        "vip_pool_end": "",
        "probe_targets": probe_url,
        "probe_interval": "1.0",
        "probe_timeout": "1.5",
        "probe_fall": "2",
        "probe_rise": "2",
        "advert_int": "1.0",
        "switch_hold_seconds": "15.0",
        "auto_return": "1",
        "expected_revision": "0",
    }


# --------------------------------------------------------------------------
# Formular -> validierte Einstellungen
# --------------------------------------------------------------------------

def _text(form: Mapping[str, Any], key: str) -> str:
    value = form.get(key, "")
    return value.strip() if isinstance(value, str) else ""


def _int_field(form: Mapping[str, Any], key: str, label: str) -> int:
    raw = _text(form, key)
    try:
        return int(raw, 10)
    except ValueError:
        raise ValidationError(f"{label}: ganze Zahl erwartet (statt {raw!r}).") from None


def _float_field(form: Mapping[str, Any], key: str, label: str) -> float:
    raw = _text(form, key)
    try:
        return float(raw)
    except ValueError:
        raise ValidationError(f"{label}: Zahl erwartet (statt {raw!r}).") from None


def _probe_targets_from_text(text: str) -> list[dict[str, Any]]:
    targets: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if "|" in line:
            url, marker = line.split("|", 1)
            targets.append({"url": url.strip(), "expect_contains": marker.strip() or None})
        else:
            targets.append({"url": line, "expect_contains": None})
    return targets


def _truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"1", "on", "true", "yes"}


def form_to_settings(
    form: Mapping[str, Any],
    *,
    devices: Sequence[str],
    previous_cluster: ClusterConfig | None = None,
    device_names: Mapping[str, str] | None = None,
) -> HaPanelSettings:
    """Validiert das Formular mit den gemeinsamen Modellen und hebt die Revision an.

    ``previous_cluster`` ist die zuletzt gespeicherte Cluster-Konfiguration
    (aus der Datenbank oder aus ``cluster.json``). Ist ihr Inhalt – abgesehen
    von ``revision`` – verschieden, wird genau um eins erhöht. Ohne Vorgänger
    beginnt die Zählung bei 1.
    """
    local_node_id = _text(form, "local_node_id") or new_node_id()
    peer_node_id = _text(form, "peer_node_id") or new_node_id()
    local_physical_ip = _text(form, "local_physical_ip")
    peer_physical_ip = _text(form, "peer_physical_ip")
    local_lan_cidr = _text(form, "local_lan_cidr")

    local_raw = {
        "node_id": local_node_id,
        "physical_ip": local_physical_ip,
        "lan_interface": _text(form, "local_lan_interface"),
        "tunnel_interface": _text(form, "local_tunnel_interface"),
        "tunnel_file": _text(form, "local_tunnel_file"),
        "base_priority": _int_field(form, "local_base_priority", "Diese Node, Basispriorität"),
        "lan_cidr": local_lan_cidr,
        "peer_ip": peer_physical_ip,
        "peer_node_id": peer_node_id,
    }
    try:
        local = NodeConfig.from_dict(local_raw)
    except ValidationError as exc:
        raise ValidationError(f"Diese Node: {exc}") from None

    peer_raw = {
        "node_id": peer_node_id,
        "physical_ip": peer_physical_ip,
        "lan_interface": _text(form, "peer_lan_interface"),
        "tunnel_interface": _text(form, "peer_tunnel_interface"),
        "tunnel_file": _text(form, "peer_tunnel_file"),
        "base_priority": _int_field(form, "peer_base_priority", "Gegen-Node, Basispriorität"),
        "lan_cidr": local_lan_cidr,
        "peer_ip": local_physical_ip,
        "peer_node_id": local_node_id,
    }
    try:
        peer = NodeConfig.from_dict(peer_raw)
    except ValidationError as exc:
        raise ValidationError(f"Gegen-Node: {exc}") from None

    revision = previous_cluster.revision if previous_cluster is not None else 1
    if device_names is None:
        device_names = dict(previous_cluster.device_names) if previous_cluster is not None else {}
    device_set = set(devices)
    names = {
        str(ip): str(name)
        for ip, name in device_names.items()
        if str(ip) in device_set
    }
    cluster_raw: dict[str, Any] = {
        "cluster_id": _text(form, "cluster_id") or new_cluster_id(),
        "revision": revision,
        "vip": _text(form, "vip"),
        "vrid": _int_field(form, "vrid", "VRID"),
        "devices": list(devices),
        "probe_targets": _probe_targets_from_text(_text(form, "probe_targets")),
        "auto_return": _truthy(form.get("auto_return")),
    }
    if names:
        cluster_raw["device_names"] = names
    for key, label in (
        ("probe_interval", "probe_interval"),
        ("probe_timeout", "probe_timeout"),
        ("advert_int", "advert_int"),
        ("switch_hold_seconds", "switch_hold_seconds"),
    ):
        if _text(form, key):
            cluster_raw[key] = _float_field(form, key, label)
    for key, label in (("probe_fall", "probe_fall"), ("probe_rise", "probe_rise")):
        if _text(form, key):
            cluster_raw[key] = _int_field(form, key, label)
    try:
        candidate = ClusterConfig.from_dict(cluster_raw)
    except ValidationError as exc:
        raise ValidationError(f"Cluster: {exc}") from None
    if previous_cluster is not None and candidate != previous_cluster:
        cluster = candidate.with_revision(revision + 1)
    else:
        cluster = candidate

    try:
        validate_pair(local, peer, cluster)
    except ValidationError as exc:
        raise ValidationError(f"Paarung: {exc}") from None

    pool_start = _text(form, "vip_pool_start")
    pool_end = _text(form, "vip_pool_end")
    if pool_start or pool_end:
        if not pool_start or not pool_end:
            raise ValidationError("vip_pool: start und end müssen beide gesetzt sein.")
        try:
            vip_pool = VipPool.from_dict({"start": pool_start, "end": pool_end})
        except ValidationError as exc:
            raise ValidationError(f"vip_pool: {exc}") from None
    else:
        vip_pool = None
    return HaPanelSettings(local=local, peer=peer, cluster=cluster, vip_pool=vip_pool)


# --------------------------------------------------------------------------
# Dateien
# --------------------------------------------------------------------------

def write_config_files(
    config_dir: Path | str, settings: HaPanelSettings
) -> list[str]:
    """Schreibt ``node.json`` und ``cluster.json`` atomar; liefert geänderte Namen.

    Unveränderte Dateien werden nicht angefasst. ``node.json`` zuerst: die
    neue Revision in ``cluster.json`` wirkt damit als letzter, atomarer
    Umschaltpunkt. Da der Agent in jedem Tick neu liest und bei ungültigen
    Dateien die alte Konfiguration behält, ist das kurze Zwischenfenster
    unkritisch.
    """
    directory = Path(config_dir)
    directory.mkdir(parents=True, exist_ok=True)
    changed: list[str] = []
    for name, text in (
        ("node.json", config_file_text(settings.local)),
        ("cluster.json", cluster_file_text(settings.cluster)),
    ):
        target = directory / name
        try:
            current = target.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            current = None
        if current == text:
            continue
        atomic_write_text(target, text, mode=CONFIG_FILE_MODE)
        changed.append(name)
    return changed


def read_config_files(config_dir: Path | str) -> tuple[NodeConfig, ClusterConfig]:
    """Liest und validiert ein vorhandenes Paar genau wie der Host-Agent."""
    return load_config_files(Path(config_dir))


# --------------------------------------------------------------------------
# Peer-Paket
# --------------------------------------------------------------------------

def peer_bundle(settings: HaPanelSettings) -> dict[str, Any]:
    """Paket für die Gegen-Node: sie wird dort zur lokalen Node."""
    return {
        "format": PEER_BUNDLE_FORMAT,
        "version": PEER_BUNDLE_VERSION,
        "local": settings.peer.to_dict(),
        "peer": settings.local.to_dict(),
        "cluster": settings.cluster.to_dict(),
    }


def peer_bundle_json(settings: HaPanelSettings) -> str:
    return _json_text(peer_bundle(settings))


def parse_peer_bundle(raw: str | bytes | Mapping[str, Any]) -> HaPanelSettings:
    """Validiert ein Peer-Paket und liefert die Einstellungen der Gegen-Node."""
    if isinstance(raw, (str, bytes)):
        try:
            if isinstance(raw, bytes):
                if len(raw) > PEER_BUNDLE_MAX_BYTES:
                    raise ValidationError(
                        f"Peer-Paket: größer als {PEER_BUNDLE_MAX_BYTES} Bytes."
                    )
                raw = raw.decode("utf-8")
            if len(raw) > PEER_BUNDLE_MAX_BYTES:
                raise ValidationError(
                    f"Peer-Paket: größer als {PEER_BUNDLE_MAX_BYTES} Bytes."
                )
            data = json.loads(raw, object_pairs_hook=strict_object)
        except (ValueError, TypeError, UnicodeDecodeError) as exc:
            raise ValidationError(f"Peer-Paket: ungültiges JSON: {exc}") from None
    else:
        data = raw
    if not isinstance(data, Mapping):
        raise ValidationError("Peer-Paket: JSON-Objekt erwartet.")
    if data.get("format") != PEER_BUNDLE_FORMAT:
        raise ValidationError("Peer-Paket: unbekanntes Format.")
    if isinstance(data.get("version"), bool) or data.get("version") != PEER_BUNDLE_VERSION:
        raise ValidationError("Peer-Paket: unbekannte Version.")
    present = set(data)
    if present != _PEER_BUNDLE_KEYS:
        missing = sorted(_PEER_BUNDLE_KEYS - present)
        unknown = sorted(present - _PEER_BUNDLE_KEYS)
        details = []
        if missing:
            details.append("fehlend: " + ", ".join(missing))
        if unknown:
            details.append("unbekannt: " + ", ".join(unknown))
        raise ValidationError("Peer-Paket: " + "; ".join(details))
    try:
        return HaPanelSettings.from_dict(
            {
                "schema_version": SETTINGS_SCHEMA,
                "local": data["local"],
                "peer": data["peer"],
                "cluster": data["cluster"],
            }
        )
    except ValidationError as exc:
        raise ValidationError(f"Peer-Paket ungültig: {exc}") from None


__all__ = [
    "ConfigError",
    "HaPanelSettings",
    "PEER_BUNDLE_FORMAT",
    "PEER_BUNDLE_VERSION",
    "SETTINGS_SCHEMA",
    "cluster_file_text",
    "config_file_text",
    "default_form_values",
    "form_to_settings",
    "form_values",
    "form_values_from_files",
    "parse_peer_bundle",
    "peer_bundle",
    "peer_bundle_json",
    "read_config_files",
    "write_config_files",
]
