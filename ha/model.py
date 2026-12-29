"""Validierte, unveränderliche Konfigurationsmodelle für HA.

Die Modelle kennen weder SQLite noch Flask oder das Betriebssystem. Dadurch
können Webprozess, Host-Agent und spätere Abgleiche exakt dieselben Verträge
verwenden. Änderungen an einer Konfiguration erhalten immer eine neue Revision.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, urlsplit, urlunsplit

from .common import bounded_int, bounded_number, strict_object

SCHEMA_VERSION = 1

# Diese Werte sind Teil der MVP-Politik und keine frei erfundenen Defaults:
# -60 ist das vorgegebene Healthcheck-Gewicht. Basisprioritäten bleiben klein
# genug, dass ein gesunder Master mit Haltebonus jede gesunde Basispriorität
# sicher übertreffen kann (maximal 254).
HEALTH_WEIGHT = -60
# Mit Gewicht -60 muss auch der schlechteste Fall noch eine echte Priorität
# (nicht die für "Master verzichtet" reservierte 0) ergeben.
MIN_BASE_PRIORITY = 61
MAX_BASE_PRIORITY = 150
MAX_VRRP_PRIORITY = 254

DEFAULT_PROBE_INTERVAL = 1.0
DEFAULT_PROBE_TIMEOUT = 1.5
DEFAULT_PROBE_FALL = 2
DEFAULT_PROBE_RISE = 2
DEFAULT_ADVERT_INT = 1.0
DEFAULT_SWITCH_HOLD_SECONDS = 15.0

MAX_DEVICES = 1024
MAX_PROBE_TARGETS = 8
MAX_VIP_POOL_SIZE = 1024
MAX_DEVICE_NAME_LENGTH = 64

HEX_ID_RE = re.compile(r"[0-9a-f]{32}\Z")
IFNAME_RE = re.compile(r"[A-Za-z0-9_.:@-]{1,15}\Z")
_HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_SCHEME_RE = re.compile(r"[a-z][a-z0-9+.-]*")


class ValidationError(ValueError):
    """Ein Konfigurationswert verletzt den gemeinsamen HA-Vertrag."""


def _fail(field: str, message: str) -> None:
    raise ValidationError(f"{field}: {message}")


def _mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        _fail(field, "muss ein JSON-Objekt sein.")
    return value


def _check_keys(
    raw: Mapping[str, Any],
    *,
    allowed: set[str],
    required: set[str],
    field: str,
) -> None:
    missing = sorted(required - set(raw))
    if missing:
        _fail(field, "fehlende Felder: " + ", ".join(missing))
    unknown = sorted(set(raw) - allowed)
    if unknown:
        _fail(field, "unbekannte Felder: " + ", ".join(unknown))


def _int(value: Any, field: str, minimum: int, maximum: int) -> int:
    try:
        return bounded_int(value, field, minimum=minimum, maximum=maximum)
    except ValueError as exc:
        raise ValidationError(str(exc)) from None


def _number(value: Any, field: str, minimum: float, maximum: float) -> float:
    try:
        return bounded_number(value, field, minimum=minimum, maximum=maximum)
    except ValueError as exc:
        raise ValidationError(str(exc)) from None


def _boolean(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        _fail(field, "muss true oder false sein.")
    return value


def _string(
    value: Any,
    field: str,
    *,
    minimum: int = 1,
    maximum: int = 512,
    strip: bool = True,
) -> str:
    if not isinstance(value, str):
        _fail(field, "muss eine Zeichenkette sein.")
    result = value.strip() if strip else value
    if not minimum <= len(result) <= maximum:
        _fail(field, f"Länge muss zwischen {minimum} und {maximum} liegen.")
    if any(ord(char) < 32 or ord(char) == 127 for char in result):
        _fail(field, "enthält Steuerzeichen.")
    try:
        result.encode("utf-8", "strict")
    except UnicodeEncodeError:
        _fail(field, "enthält ungültige Unicode-Zeichen.")
    return result


def normalize_device_name(value: Any, field: str = "device_name") -> str:
    """Validiert einen eigenen Gerätenamen (getrimmt, 1–64 Zeichen).

    Unicode und Leerzeichen sind erlaubt; Steuerzeichen und Zeilenumbrüche
    werden abgelehnt. Die Länge wird nach dem Trimmen in Unicode-Zeichen
    gemessen.
    """
    return _string(value, field, minimum=1, maximum=MAX_DEVICE_NAME_LENGTH)


def _id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not HEX_ID_RE.fullmatch(value):
        _fail(field, "muss aus genau 32 klein geschriebenen Hexadezimalzeichen bestehen.")
    return value


def _ipv4(value: Any, field: str) -> str:
    if not isinstance(value, str):
        _fail(field, "muss eine IPv4-Adresse als Zeichenkette sein.")
    raw = value.strip()
    try:
        address = ipaddress.IPv4Address(raw)
    except ValueError:
        _fail(field, "keine gültige IPv4-Adresse.")
    if (
        address.is_unspecified
        or address.is_loopback
        or address.is_multicast
        or address.is_link_local
        or address.is_reserved
    ):
        _fail(field, "keine verwendbare LAN-Adresse.")
    return str(address)


def is_public_unicast_ipv4(address: ipaddress.IPv4Address) -> bool:
    """Nur im öffentlichen Internet erreichbare Unicast-Adressen.

    ``is_global`` allein genügt nicht: In den unterstützten Python-Versionen
    können Multicast-Adressen dieses Merkmal ebenfalls tragen.
    """
    return (
        address.is_global
        and not address.is_private
        and not address.is_multicast
        and not address.is_unspecified
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_reserved
    )


def _lan(value: Any, field: str) -> ipaddress.IPv4Network:
    if not isinstance(value, str):
        _fail(field, "muss ein IPv4-Netz als Zeichenkette sein.")
    try:
        network = ipaddress.IPv4Network(value.strip(), strict=False)
    except ValueError:
        _fail(field, "kein gültiges IPv4-Netz.")
    if not 8 <= network.prefixlen <= 30:
        _fail(field, "das Präfix muss zwischen /8 und /30 liegen.")
    return network


def _interface_name(value: Any, field: str) -> str:
    name = _string(value, field, maximum=15, strip=False)
    if not IFNAME_RE.fullmatch(name) or name in (".", ".."):
        _fail(field, "kein gültiger Linux-Interface-Name.")
    return name


def _list(value: Any, field: str, *, minimum: int, maximum: int) -> list[Any]:
    if not isinstance(value, (list, tuple)):
        _fail(field, "muss eine Liste sein.")
    if not minimum <= len(value) <= maximum:
        _fail(field, f"muss zwischen {minimum} und {maximum} Einträge enthalten.")
    return list(value)


def _normalize_url(value: Any, field: str) -> str:
    text = _string(value, field, maximum=2048)
    if any(char.isspace() for char in text) or "\\" in text:
        _fail(field, "enthält unzulässige Leer- oder Trennzeichen.")
    if any(ord(char) > 127 for char in text):
        _fail(field, "URLs müssen ASCII sein; Nicht-ASCII-Zeichen bitte prozentkodieren.")
    try:
        parts: SplitResult = urlsplit(text)
        port = parts.port
    except ValueError:
        _fail(field, "keine gültige URL.")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        _fail(field, "nur http und https werden unterstützt.")
    if not _SCHEME_RE.fullmatch(scheme):
        _fail(field, "kein gültiges URL-Schema.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        _fail(field, "Zugangsdaten in der URL sind nicht erlaubt.")
    if parts.fragment or "#" in text:
        _fail(field, "URL-Fragmente werden nicht unterstützt.")
    host = parts.hostname
    if not host or ":" in host or "%" in host:
        _fail(field, "die URL braucht einen IPv4- oder Domain-Host ohne IPv6.")
    try:
        literal_host = ipaddress.IPv4Address(host)
    except ValueError:
        literal_host = None
    if literal_host is not None:
        if not is_public_unicast_ipv4(literal_host):
            _fail(field, "eine IPv4 in der URL muss öffentliche Unicast sein.")
        host = str(literal_host)
    else:
        host = host.lower()
        if len(host) > 253 or "." not in host:
            _fail(field, "der URL-Host muss eine vollständige Domain oder IPv4-Adresse sein.")
        labels = host.rstrip(".").split(".")
        if any(not _HOST_LABEL_RE.fullmatch(label) for label in labels):
            _fail(field, "der URL-Host enthält eine ungültige Domain-Bezeichnung.")
        host = ".".join(labels)
    default_port = 80 if scheme == "http" else 443
    if port is not None and not 1 <= port <= 65535:
        _fail(field, "der URL-Port muss zwischen 1 und 65535 liegen.")
    netloc = host + (f":{port}" if port is not None and port != default_port else "")
    path = parts.path or "/"
    if not path.startswith("/"):
        _fail(field, "der URL-Pfad ist ungültig.")
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def _strict_json_loads(text: str) -> Any:
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        try:
            return strict_object(pairs)
        except ValueError as exc:
            raise ValidationError(f"JSON: {exc}.") from None

    try:
        return json.loads(text, object_pairs_hook=no_duplicates)
    except ValidationError:
        raise
    except (ValueError, TypeError) as exc:
        raise ValidationError(f"Ungültiges JSON: {exc}") from exc


def new_cluster_id() -> str:
    return secrets.token_hex(16)


def new_node_id() -> str:
    return secrets.token_hex(16)


@dataclass(frozen=True)
class ProbeTarget:
    """Ein per HTTP(S) abzurufendes Ziel; der Body-Marker ist optional."""

    url: str
    expect_contains: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "expect_contains": self.expect_contains}

    @classmethod
    def from_dict(cls, raw: Any, field: str = "probe_target") -> "ProbeTarget":
        data = _mapping(raw, field)
        _check_keys(data, allowed={"url", "expect_contains"}, required={"url"}, field=field)
        url = _normalize_url(data["url"], f"{field}.url")
        marker = data.get("expect_contains")
        if marker is not None:
            marker = _string(marker, f"{field}.expect_contains", maximum=128)
        return cls(url=url, expect_contains=marker)


@dataclass(frozen=True)
class ClusterConfig:
    """Clusterweite Einstellungen; physische Node-Daten gehören nicht hierher."""

    cluster_id: str
    revision: int
    vip: str
    vrid: int
    devices: tuple[str, ...]
    probe_targets: tuple[ProbeTarget, ...]
    device_names: tuple[tuple[str, str], ...] = ()
    probe_interval: float = DEFAULT_PROBE_INTERVAL
    probe_timeout: float = DEFAULT_PROBE_TIMEOUT
    probe_fall: int = DEFAULT_PROBE_FALL
    probe_rise: int = DEFAULT_PROBE_RISE
    advert_int: float = DEFAULT_ADVERT_INT
    switch_hold_seconds: float = DEFAULT_SWITCH_HOLD_SECONDS
    auto_return: bool = True
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema_version": self.schema_version,
            "cluster_id": self.cluster_id,
            "revision": self.revision,
            "vip": self.vip,
            "vrid": self.vrid,
            "devices": list(self.devices),
            "probe_targets": [target.to_dict() for target in self.probe_targets],
            "probe_interval": self.probe_interval,
            "probe_timeout": self.probe_timeout,
            "probe_fall": self.probe_fall,
            "probe_rise": self.probe_rise,
            "advert_int": self.advert_int,
            "switch_hold_seconds": self.switch_hold_seconds,
            "auto_return": self.auto_return,
        }
        if self.device_names:
            result["device_names"] = dict(self.device_names)
        return result

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    def config_hash(self) -> str:
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    @classmethod
    def from_dict(cls, raw: Any) -> "ClusterConfig":
        field = "cluster_config"
        data = _mapping(raw, field)
        allowed = {
            "schema_version", "cluster_id", "revision", "vip", "vrid", "devices",
            "probe_targets", "probe_interval", "probe_timeout", "probe_fall",
            "probe_rise", "advert_int", "switch_hold_seconds", "auto_return",
            "device_names",
        }
        _check_keys(data, allowed=allowed, required={
            "cluster_id", "revision", "vip", "vrid", "devices", "probe_targets",
        }, field=field)
        schema_version = _int(data.get("schema_version", SCHEMA_VERSION),
                              "schema_version", 1, 1)
        cluster_id = _id(data["cluster_id"], "cluster_id")
        revision = _int(data["revision"], "revision", 1, 2**63 - 1)
        vip = _ipv4(data["vip"], "vip")
        vrid = _int(data["vrid"], "vrid", 1, 255)

        raw_devices = _list(data["devices"], "devices", minimum=0, maximum=MAX_DEVICES)
        devices: list[str] = []
        seen: set[str] = set()
        for index, value in enumerate(raw_devices):
            device = _ipv4(value, f"devices[{index}]")
            if device == vip:
                _fail(f"devices[{index}]", "die VIP darf nicht als Geräte-IP eingetragen sein.")
            if device in seen:
                _fail(f"devices[{index}]", f"doppelte Geräte-IP {device}.")
            seen.add(device)
            devices.append(device)

        names_raw = data.get("device_names")
        names: list[tuple[str, str]] = []
        if names_raw is not None:
            if not isinstance(names_raw, Mapping):
                _fail("device_names", "muss ein JSON-Objekt (IP → Name) sein.")
            for ip_key, name_value in names_raw.items():
                ip = _ipv4(ip_key, f"device_names[{ip_key!r}]")
                if ip not in seen:
                    _fail(f"device_names[{ip_key!r}]",
                          "die IP ist nicht in devices eingetragen.")
                name = normalize_device_name(name_value, f"device_names[{ip_key!r}]")
                names.append((ip, name))
        names.sort(key=lambda item: item[0])

        raw_targets = _list(data["probe_targets"], "probe_targets",
                            minimum=1, maximum=MAX_PROBE_TARGETS)
        targets: list[ProbeTarget] = []
        target_keys: set[tuple[str, str | None]] = set()
        for index, value in enumerate(raw_targets):
            target = ProbeTarget.from_dict(value, f"probe_targets[{index}]")
            key = (target.url, target.expect_contains)
            if key in target_keys:
                _fail(f"probe_targets[{index}]", "doppeltes Probe-Ziel.")
            target_keys.add(key)
            targets.append(target)

        probe_interval = _number(data.get("probe_interval", DEFAULT_PROBE_INTERVAL),
                                 "probe_interval", 0.25, 60.0)
        probe_timeout = _number(data.get("probe_timeout", DEFAULT_PROBE_TIMEOUT),
                                "probe_timeout", 0.1, 30.0)
        probe_fall = _int(data.get("probe_fall", DEFAULT_PROBE_FALL), "probe_fall", 1, 20)
        probe_rise = _int(data.get("probe_rise", DEFAULT_PROBE_RISE), "probe_rise", 1, 20)
        advert_int = _number(data.get("advert_int", DEFAULT_ADVERT_INT), "advert_int", 0.2, 10.0)
        switch_hold = _number(data.get("switch_hold_seconds", DEFAULT_SWITCH_HOLD_SECONDS),
                              "switch_hold_seconds", 5.0, 300.0)
        auto_return = _boolean(data.get("auto_return", True), "auto_return")
        return cls(
            schema_version=schema_version,
            cluster_id=cluster_id,
            revision=revision,
            vip=vip,
            vrid=vrid,
            devices=tuple(devices),
            probe_targets=tuple(targets),
            device_names=tuple(names),
            probe_interval=probe_interval,
            probe_timeout=probe_timeout,
            probe_fall=probe_fall,
            probe_rise=probe_rise,
            advert_int=advert_int,
            switch_hold_seconds=switch_hold,
            auto_return=auto_return,
        )

    def with_revision(self, revision: int) -> "ClusterConfig":
        """Erzeugt eine neu validierte Revision, ohne die Node-Daten zu ändern."""
        if isinstance(revision, bool) or not isinstance(revision, int) or revision <= self.revision:
            raise ValidationError("revision: eine neue Revision muss größer als die bisherige sein.")
        raw = self.to_dict()
        raw["revision"] = revision
        return ClusterConfig.from_dict(raw)

    def with_devices(self, devices: Iterable[str], revision: int) -> "ClusterConfig":
        if isinstance(revision, bool) or not isinstance(revision, int) or revision <= self.revision:
            raise ValidationError("revision: eine neue Revision muss größer als die bisherige sein.")
        raw = self.to_dict()
        new_devices = list(devices)
        raw["devices"] = new_devices
        if raw.get("device_names"):
            normalized_new = set()
            for value in new_devices:
                if isinstance(value, str):
                    try:
                        normalized_new.add(str(ipaddress.IPv4Address(value.strip())))
                    except ValueError:
                        pass
            kept = {
                ip: name for ip, name in raw["device_names"].items()
                if ip in normalized_new
            }
            if kept:
                raw["device_names"] = kept
            else:
                raw.pop("device_names", None)
        raw["revision"] = revision
        return ClusterConfig.from_dict(raw)

    def with_device_names(
        self, names: Mapping[str, str] | Iterable[tuple[str, str]], revision: int
    ) -> "ClusterConfig":
        """Ersetzt die Anzeigenamen; die Geräteliste bleibt unverändert."""
        if isinstance(revision, bool) or not isinstance(revision, int) or revision <= self.revision:
            raise ValidationError("revision: eine neue Revision muss größer als die bisherige sein.")
        raw = self.to_dict()
        pairs = list(names.items()) if isinstance(names, Mapping) else list(names)
        mapping: dict[str, str] = {}
        for ip, name in pairs:
            mapping[str(ip)] = name
        if mapping:
            raw["device_names"] = mapping
        else:
            raw.pop("device_names", None)
        raw["revision"] = revision
        return ClusterConfig.from_dict(raw)

    @classmethod
    def from_json(cls, text: str | bytes) -> "ClusterConfig":
        if isinstance(text, bytes):
            if len(text) > 262144:
                raise ValidationError("cluster_config: JSON ist zu groß.")
            try:
                text = text.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValidationError("cluster_config: ungültiges UTF-8.") from exc
        if not isinstance(text, str) or len(text) > 262144:
            raise ValidationError("cluster_config: JSON ist zu groß oder kein Text.")
        return cls.from_dict(_strict_json_loads(text))


@dataclass(frozen=True)
class NodeConfig:
    """Node-lokale Daten. Dieses Objekt wird niemals an den Peer übertragen."""

    node_id: str
    physical_ip: str
    lan_interface: str
    tunnel_interface: str
    tunnel_file: str
    base_priority: int
    lan_cidr: str
    peer_ip: str | None = None
    peer_node_id: str | None = None
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "node_id": self.node_id,
            "physical_ip": self.physical_ip,
            "lan_interface": self.lan_interface,
            "tunnel_interface": self.tunnel_interface,
            "tunnel_file": self.tunnel_file,
            "base_priority": self.base_priority,
            "lan_cidr": self.lan_cidr,
            "peer_ip": self.peer_ip,
            "peer_node_id": self.peer_node_id,
        }

    def canonical_bytes(self) -> bytes:
        return json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")

    @classmethod
    def from_dict(cls, raw: Any) -> "NodeConfig":
        field = "node_config"
        data = _mapping(raw, field)
        allowed = {
            "schema_version", "node_id", "physical_ip", "lan_interface",
            "tunnel_interface", "tunnel_file", "base_priority", "lan_cidr",
            "peer_ip", "peer_node_id",
        }
        required = {
            "node_id", "physical_ip", "lan_interface", "tunnel_interface",
            "tunnel_file", "base_priority", "lan_cidr",
        }
        _check_keys(data, allowed=allowed, required=required, field=field)
        schema_version = _int(data.get("schema_version", SCHEMA_VERSION),
                              "schema_version", 1, 1)
        node_id = _id(data["node_id"], "node_id")
        physical_ip = _ipv4(data["physical_ip"], "physical_ip")
        lan_interface = _interface_name(data["lan_interface"], "lan_interface")
        tunnel_interface = _interface_name(data["tunnel_interface"], "tunnel_interface")
        if lan_interface == tunnel_interface:
            _fail("tunnel_interface", "LAN- und Tunnel-Interface müssen verschieden sein.")
        tunnel_file = _string(data["tunnel_file"], "tunnel_file", maximum=4096)
        if not tunnel_file.startswith("/") or "\x00" in tunnel_file:
            _fail("tunnel_file", "muss ein absoluter POSIX-Pfad auf der lokalen Node sein.")
        base_priority = _int(data["base_priority"], "base_priority",
                             MIN_BASE_PRIORITY, MAX_BASE_PRIORITY)
        network = _lan(data["lan_cidr"], "lan_cidr")
        physical_address = ipaddress.IPv4Address(physical_ip)
        if physical_address not in network:
            _fail("physical_ip", "liegt nicht in lan_cidr.")
        if physical_address in (network.network_address, network.broadcast_address):
            _fail("physical_ip", "darf nicht Netzwerk- oder Broadcast-Adresse sein.")

        peer_ip_raw = data.get("peer_ip")
        peer_id_raw = data.get("peer_node_id")
        if (peer_ip_raw is None) != (peer_id_raw is None):
            _fail("peer_ip", "peer_ip und peer_node_id müssen gemeinsam gesetzt oder leer sein.")
        peer_ip: str | None = None
        peer_node_id: str | None = None
        if peer_ip_raw is not None:
            peer_ip = _ipv4(peer_ip_raw, "peer_ip")
            peer_node_id = _id(peer_id_raw, "peer_node_id")
            peer_address = ipaddress.IPv4Address(peer_ip)
            if peer_address not in network:
                _fail("peer_ip", "liegt nicht in lan_cidr.")
            if peer_address in (network.network_address, network.broadcast_address):
                _fail("peer_ip", "darf nicht Netzwerk- oder Broadcast-Adresse sein.")
            if peer_ip == physical_ip or peer_node_id == node_id:
                _fail("peer_ip", "Peer muss eine andere Node sein.")
        return cls(
            schema_version=schema_version,
            node_id=node_id,
            physical_ip=physical_ip,
            lan_interface=lan_interface,
            tunnel_interface=tunnel_interface,
            tunnel_file=tunnel_file,
            base_priority=base_priority,
            lan_cidr=str(network),
            peer_ip=peer_ip,
            peer_node_id=peer_node_id,
        )

    @classmethod
    def from_json(cls, text: str | bytes) -> "NodeConfig":
        if isinstance(text, bytes):
            if len(text) > 65536:
                raise ValidationError("node_config: JSON ist zu groß.")
            try:
                text = text.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValidationError("node_config: ungültiges UTF-8.") from exc
        if not isinstance(text, str) or len(text) > 65536:
            raise ValidationError("node_config: JSON ist zu groß oder kein Text.")
        return cls.from_dict(_strict_json_loads(text))


def validate_node_with_cluster(
    node: NodeConfig, cluster: ClusterConfig, *, allow_unpaired: bool = False
) -> None:
    """Prüft die Beziehung einer lokalen Node zu einer Clusterkonfiguration."""
    network = ipaddress.IPv4Network(node.lan_cidr)
    if not allow_unpaired and (node.peer_ip is None or node.peer_node_id is None):
        raise ValidationError("node_config: Peer-Adresse und Peer-Node-ID fehlen für die Paarung.")
    for field, value in (("vip", cluster.vip), ("physical_ip", node.physical_ip)):
        address = ipaddress.IPv4Address(value)
        if address not in network:
            _fail(field, "liegt nicht im LAN der Node.")
        if address in (network.network_address, network.broadcast_address):
            _fail(field, "darf nicht Netzwerk- oder Broadcast-Adresse des LANs sein.")
    if cluster.vip == node.physical_ip:
        _fail("vip", "die VIP darf nicht die physische Node-IP sein.")
    if cluster.vip == node.peer_ip:
        _fail("vip", "die VIP darf nicht die physische Peer-IP sein.")
    if node.physical_ip in cluster.devices:
        _fail("devices", "die physische Node-IP darf nicht als Geräte-IP eingetragen sein.")
    if node.peer_ip is not None and node.peer_ip in cluster.devices:
        _fail("devices", "die physische Peer-IP darf nicht als Geräte-IP eingetragen sein.")
    for index, device in enumerate(cluster.devices):
        address = ipaddress.IPv4Address(device)
        if address not in network:
            _fail(f"devices[{index}]", "liegt nicht im LAN der Node.")
        if address in (network.network_address, network.broadcast_address):
            _fail(f"devices[{index}]", "darf nicht Netzwerk- oder Broadcast-Adresse sein.")


def validate_pair(local: NodeConfig, peer: NodeConfig, cluster: ClusterConfig) -> None:
    """Prüft, ob zwei lokale Konfigurationen wirklich ein Paar mit einer VIP bilden."""
    if local.lan_cidr != peer.lan_cidr:
        raise ValidationError("node_config: beide Nodes müssen dasselbe LAN-CIDR verwenden.")
    validate_node_with_cluster(local, cluster)
    validate_node_with_cluster(peer, cluster)
    if local.node_id == peer.node_id or local.physical_ip == peer.physical_ip:
        raise ValidationError("node_config: beide Nodes müssen unterschiedliche Identitäten und IPs haben.")
    if local.peer_ip != peer.physical_ip or local.peer_node_id != peer.node_id:
        raise ValidationError("node_config: lokale Peer-Angaben passen nicht zur Gegenstelle.")
    if peer.peer_ip != local.physical_ip or peer.peer_node_id != local.node_id:
        raise ValidationError("node_config: die Peer-Angaben der Gegenstelle passen nicht.")
    if local.base_priority == peer.base_priority:
        raise ValidationError("node_config: Basisprioritäten müssen sich unterscheiden.")


@dataclass(frozen=True)
class VipPool:
    """Vorbereiteter, ausschließlich für VIPs vorgesehener Adressbereich der A-Node.

    Das Modell ist validiert und getestet, wird im HA-Formular aber noch nicht
    für VIP-Vorschläge verwendet; die Anbindung ist ein eigenes Feature.
    """

    start: str
    end: str

    def to_dict(self) -> dict[str, str]:
        return {"start": self.start, "end": self.end}

    @classmethod
    def from_dict(cls, raw: Any) -> "VipPool":
        data = _mapping(raw, "vip_pool")
        _check_keys(data, allowed={"start", "end"}, required={"start", "end"}, field="vip_pool")
        start = _ipv4(data["start"], "vip_pool.start")
        end = _ipv4(data["end"], "vip_pool.end")
        if ipaddress.IPv4Address(start) > ipaddress.IPv4Address(end):
            _fail("vip_pool", "start muss kleiner oder gleich end sein.")
        size = int(ipaddress.IPv4Address(end)) - int(ipaddress.IPv4Address(start)) + 1
        if size > MAX_VIP_POOL_SIZE:
            _fail("vip_pool", f"darf höchstens {MAX_VIP_POOL_SIZE} Adressen umfassen.")
        return cls(start=start, end=end)

    def candidates(self, lan_cidr: str, excluded: Iterable[str] = ()) -> tuple[str, ...]:
        """Liefert die statisch zulässigen Kandidaten; eine ARP-Prüfung folgt später."""
        network = _lan(lan_cidr, "lan_cidr")
        blocked: set[ipaddress.IPv4Address] = {
            network.network_address,
            network.broadcast_address,
        }
        for index, value in enumerate(excluded):
            blocked.add(ipaddress.IPv4Address(_ipv4(value, f"excluded[{index}]")))
        first = ipaddress.IPv4Address(self.start)
        last = ipaddress.IPv4Address(self.end)
        if first not in network or last not in network:
            _fail("vip_pool", "start und end müssen innerhalb lan_cidr liegen.")
        return tuple(
            str(ipaddress.IPv4Address(number))
            for number in range(int(first), int(last) + 1)
            if ipaddress.IPv4Address(number) not in blocked
        )
