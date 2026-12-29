from __future__ import annotations

import copy

import pytest

from ha.model import (
    ClusterConfig,
    MAX_VIP_POOL_SIZE,
    NodeConfig,
    ProbeTarget,
    ValidationError,
    VipPool,
    new_cluster_id,
    new_node_id,
    validate_node_with_cluster,
    validate_pair,
)


CLUSTER_ID = "0123456789abcdef0123456789abcdef"
NODE_A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
NODE_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"


def cluster_data(**changes):
    data = {
        "cluster_id": CLUSTER_ID,
        "revision": 1,
        "vip": "192.168.10.240",
        "vrid": 51,
        "devices": ["192.168.10.92", "192.168.10.128"],
        "probe_targets": [
            {
                "url": "https://probe.example.test/v1/status",
                "expect_contains": "awg-probe-ok",
            }
        ],
        "probe_interval": 1.0,
        "probe_timeout": 1.5,
        "probe_fall": 2,
        "probe_rise": 2,
        "advert_int": 1.0,
        "switch_hold_seconds": 15.0,
        "auto_return": True,
    }
    data.update(changes)
    return data


def node_data(**changes):
    data = {
        "node_id": NODE_A,
        "physical_ip": "192.168.10.97",
        "lan_interface": "enp1s0",
        "tunnel_interface": "awglan",
        "tunnel_file": "/config/awglan.conf",
        "base_priority": 150,
        "lan_cidr": "192.168.10.0/24",
    }
    data.update(changes)
    return data


def node_b_data(**changes):
    data = node_data(
        node_id=NODE_B,
        physical_ip="192.168.10.69",
        lan_interface="br0",
        tunnel_file="/mnt/user/appdata/awg-lan-panel/awglan.conf",
        base_priority=100,
        peer_ip="192.168.10.97",
        peer_node_id=NODE_A,
    )
    data.update(changes)
    return data


def paired_a_data(**changes):
    data = node_data(peer_ip="192.168.10.69", peer_node_id=NODE_B)
    data.update(changes)
    return data


def test_valid_cluster_normalizes_and_roundtrips():
    config = ClusterConfig.from_dict(cluster_data())
    assert config.vip == "192.168.10.240"
    assert config.vrid == 51
    assert config.devices == ("192.168.10.92", "192.168.10.128")
    assert config.probe_targets[0].expect_contains == "awg-probe-ok"
    assert config.auto_return is True
    assert ClusterConfig.from_dict(config.to_dict()) == config
    assert len(config.config_hash()) == 64
    assert config.config_hash() == ClusterConfig.from_dict(cluster_data()).config_hash()


def test_cluster_defaults_are_applied():
    raw = cluster_data()
    for key in ("probe_interval", "probe_timeout", "probe_fall", "probe_rise",
                "advert_int", "switch_hold_seconds", "auto_return"):
        raw.pop(key)
    config = ClusterConfig.from_dict(raw)
    assert config.probe_interval == 1.0
    assert config.probe_timeout == 1.5
    assert config.probe_fall == config.probe_rise == 2
    assert config.advert_int == 1.0
    assert config.switch_hold_seconds == 15.0
    assert config.auto_return is True


def test_hash_changes_with_content_and_revision_but_not_dict_order():
    first = ClusterConfig.from_dict(cluster_data())
    reversed_keys = dict(reversed(list(cluster_data().items())))
    assert first.config_hash() == ClusterConfig.from_dict(reversed_keys).config_hash()
    assert first.with_revision(2).config_hash() != first.config_hash()
    assert first.with_devices(["192.168.10.92"], 2).devices == ("192.168.10.92",)
    assert first.config_hash() != first.with_devices(first.devices, 2).config_hash()
    with pytest.raises(ValidationError, match="größer"):
        first.with_revision(1)
    with pytest.raises(ValidationError, match="größer"):
        first.with_devices(first.devices, 0)


def test_cluster_json_roundtrip_and_duplicate_keys():
    config = ClusterConfig.from_dict(cluster_data())
    assert ClusterConfig.from_json(config.canonical_bytes()) == config
    with pytest.raises(ValidationError, match="doppelter Schlüssel"):
        ClusterConfig.from_json('{"cluster_id":"a","cluster_id":"b"}')
    with pytest.raises(ValidationError, match="JSON"):
        ClusterConfig.from_json("{kaputt}")
    with pytest.raises(ValidationError, match="UTF-8"):
        ClusterConfig.from_json(b"\xff")


@pytest.mark.parametrize(("field", "value", "needle"), [
    ("vip", "127.0.0.1", "vip"),
    ("vip", "192.168.10.92", "VIP"),
    ("vrid", 0, "vrid"),
    ("vrid", 256, "vrid"),
    ("vrid", True, "vrid"),
    ("revision", 0, "revision"),
    ("devices", ["192.168.10.92", "192.168.10.92"], "doppelte"),
    ("devices", ["192.168.10.240"], "VIP"),
    ("devices", ["unbekannt"], "devices"),
    ("probe_targets", [], "probe_targets"),
    ("probe_targets", [{"url": "ftp://example.test/a"}], "http"),
    ("probe_targets", [{"url": "http://user:pass@example.test/"}], "Zugangsdaten"),
    ("probe_targets", [{"url": "https://example.test/a#frag"}], "Fragmente"),
    ("probe_targets", [{"url": "https://example.test/a", "expect_contains": ""}], "expect_contains"),
    ("probe_targets", [{"url": "https://example.test/a", "expect_contains": "\ud800"}], "Unicode"),
    ("probe_targets", [{"url": "https://example.test/a", "x": 1}], "unbekannte"),
    ("probe_interval", 0.1, "probe_interval"),
    ("probe_timeout", float("nan"), "probe_timeout"),
    ("probe_timeout", 10**400, "probe_timeout"),
    ("probe_fall", 0, "probe_fall"),
    ("probe_rise", 21, "probe_rise"),
    ("advert_int", 0, "advert_int"),
    ("switch_hold_seconds", 3, "switch_hold_seconds"),
    ("auto_return", 1, "auto_return"),
    ("extra", True, "unbekannte"),
])
def test_cluster_rejects_invalid_values(field, value, needle):
    with pytest.raises(ValidationError, match=needle):
        ClusterConfig.from_dict(cluster_data(**{field: value}))


def test_cluster_requires_mandatory_fields():
    raw = cluster_data()
    raw.pop("vip")
    with pytest.raises(ValidationError, match="fehlende Felder: vip"):
        ClusterConfig.from_dict(raw)


@pytest.mark.parametrize("url, expected", [
    ("  HTTPS://Example.COM:443/status?q=1  ", "https://example.com/status?q=1"),
    ("http://8.8.8.8:8080/probe", "http://8.8.8.8:8080/probe"),
    ("https://probe.example.test", "https://probe.example.test/"),
])
def test_probe_target_normalizes_url(url, expected):
    target = ProbeTarget.from_dict({"url": url})
    assert target.url == expected
    assert target.expect_contains is None
    assert ProbeTarget.from_dict(target.to_dict()) == target


@pytest.mark.parametrize("url", [
    "http://example.test:99999/",
    "http://example.test:abc/",
    "http://example.test/wei\u00df",
    "http://example.test/a\\b",
    "http://example.test/a b",
    "http://localhost/",
    "http://-bad.example.test/",
    "https://[2001:db8::1]/",
    "http://192.168.10.1/",
    "http://224.0.0.1/",
    "http://255.255.255.255/",
    "file:///etc/passwd",
    "javascript:alert(1)",
])
def test_probe_target_rejects_unsafe_or_unsupported_urls(url):
    with pytest.raises(ValidationError):
        ProbeTarget.from_dict({"url": url})


def test_valid_nodes_and_pair():
    local = NodeConfig.from_dict(paired_a_data())
    peer = NodeConfig.from_dict(node_b_data())
    cluster = ClusterConfig.from_dict(cluster_data())
    validate_pair(local, peer, cluster)
    assert local.base_priority == 150 and peer.base_priority == 100
    assert local.lan_cidr == peer.lan_cidr == "192.168.10.0/24"
    assert NodeConfig.from_dict(local.to_dict()) == local
    assert local.tunnel_file == "/config/awglan.conf"
    assert peer.lan_interface == "br0"


def test_node_normalizes_network_and_json_roundtrip():
    node = NodeConfig.from_dict(node_data(lan_cidr="192.168.10.97/24"))
    assert node.lan_cidr == "192.168.10.0/24"
    assert NodeConfig.from_json(node.canonical_bytes()) == node


@pytest.mark.parametrize(("field", "value", "needle"), [
    ("physical_ip", "127.0.0.1", "physical_ip"),
    ("physical_ip", "192.168.11.97", "lan_cidr"),
    ("base_priority", 60, "base_priority"),
    ("base_priority", 151, "base_priority"),
    ("base_priority", True, "base_priority"),
    ("lan_interface", "enp1s0/evil", "lan_interface"),
    ("lan_interface", "x" * 16, "lan_interface"),
    ("tunnel_interface", "", "tunnel_interface"),
    ("tunnel_interface", "enp1s0", "verschieden"),
    ("tunnel_file", "relative/awglan.conf", "tunnel_file"),
    ("lan_cidr", "192.168.10.0/31", "lan_cidr"),
    ("peer_ip", "192.168.10.69", "gemeinsam"),
    ("peer_node_id", NODE_B, "gemeinsam"),
    ("peer_ip", "192.168.10.97", "gemeinsam"),
    ("extra", 1, "unbekannte"),
])
def test_node_rejects_invalid_values(field, value, needle):
    with pytest.raises(ValidationError, match=needle):
        NodeConfig.from_dict(node_data(**{field: value}))


def test_complete_peer_requires_other_identity_and_lan_address():
    with pytest.raises(ValidationError, match="andere Node"):
        NodeConfig.from_dict(node_data(peer_ip="192.168.10.69", peer_node_id=NODE_A))
    with pytest.raises(ValidationError, match="peer_ip"):
        NodeConfig.from_dict(node_data(peer_ip="10.0.0.2", peer_node_id=NODE_B))


def test_node_against_cluster_rejects_infrastructure_addresses():
    cluster = ClusterConfig.from_dict(cluster_data())
    unpaired = NodeConfig.from_dict(node_data())
    with pytest.raises(ValidationError, match="Peer-Adresse"):
        validate_node_with_cluster(unpaired, cluster)
    validate_node_with_cluster(unpaired, cluster, allow_unpaired=True)

    with pytest.raises(ValidationError, match="nicht die physische Node-IP"):
        validate_node_with_cluster(
            NodeConfig.from_dict(node_data(physical_ip="192.168.10.240")),
            cluster, allow_unpaired=True,
        )
    with pytest.raises(ValidationError, match="nicht als Geräte-IP"):
        validate_node_with_cluster(
            unpaired,
            ClusterConfig.from_dict(cluster_data(devices=["192.168.10.97"])),
            allow_unpaired=True,
        )
    with pytest.raises(ValidationError, match="nicht im LAN"):
        validate_node_with_cluster(
            unpaired,
            ClusterConfig.from_dict(cluster_data(vip="192.168.11.240")),
            allow_unpaired=True,
        )
    with pytest.raises(ValidationError, match="nicht im LAN"):
        validate_node_with_cluster(
            unpaired,
            ClusterConfig.from_dict(cluster_data(devices=["192.168.11.92"])),
            allow_unpaired=True,
        )


def test_pair_rejects_mismatched_node_local_relations():
    cluster = ClusterConfig.from_dict(cluster_data())
    a = NodeConfig.from_dict(paired_a_data())
    b = NodeConfig.from_dict(node_b_data())
    validate_pair(a, b, cluster)

    with pytest.raises(ValidationError, match="passen nicht"):
        validate_pair(a, NodeConfig.from_dict(node_b_data(peer_ip="192.168.10.98")), cluster)
    with pytest.raises(ValidationError, match="LAN-CIDR"):
        validate_pair(a, NodeConfig.from_dict(node_b_data(
            physical_ip="192.168.20.69",
            lan_cidr="192.168.20.0/24",
            peer_ip="192.168.20.97",
        )), cluster)
    with pytest.raises(ValidationError, match="Basisprioritäten"):
        validate_pair(a, NodeConfig.from_dict(node_b_data(base_priority=150)), cluster)
    with pytest.raises(ValidationError, match="andere Node"):
        validate_pair(a, NodeConfig.from_dict(node_b_data(node_id=NODE_A)), cluster)


def test_vip_pool_supports_only_designated_range():
    pool = VipPool.from_dict({"start": "192.168.10.240", "end": "192.168.10.244"})
    assert pool.candidates(
        "192.168.10.0/24",
        excluded=["192.168.10.240", "192.168.10.241", "192.168.10.243"],
    ) == ("192.168.10.242", "192.168.10.244")
    assert VipPool.from_dict(pool.to_dict()) == pool


def test_vip_pool_skips_network_and_broadcast_and_checks_lan():
    pool = VipPool.from_dict({"start": "192.168.10.0", "end": "192.168.10.3"})
    assert pool.candidates("192.168.10.0/30") == ("192.168.10.1", "192.168.10.2")
    only_reserved = VipPool.from_dict({"start": "192.168.10.0", "end": "192.168.10.0"})
    assert only_reserved.candidates("192.168.10.0/30") == ()
    with pytest.raises(ValidationError, match="innerhalb"):
        pool.candidates("192.168.11.0/24")
    with pytest.raises(ValidationError, match="start muss"):
        VipPool.from_dict({"start": "192.168.10.241", "end": "192.168.10.240"})
    with pytest.raises(ValidationError, match="höchstens"):
        VipPool.from_dict({"start": "10.0.0.1", "end": "10.0.10.0"})
    assert MAX_VIP_POOL_SIZE == 1024


def test_generated_ids_are_lowercase_hex_and_distinct():
    cluster_ids = {new_cluster_id() for _ in range(20)}
    node_ids = {new_node_id() for _ in range(20)}
    assert len(cluster_ids) == len(node_ids) == 20
    for value in cluster_ids | node_ids:
        assert len(value) == 32
        int(value, 16)
        assert value == value.lower()


def test_validation_does_not_mutate_input():
    raw = cluster_data()
    original = copy.deepcopy(raw)
    ClusterConfig.from_dict(raw)
    assert raw == original


def test_device_names_roundtrip_sorted_and_hash_stable():
    raw = cluster_data(device_names={
        "192.168.10.128": "  Büro-PC  ",
        "192.168.10.92": "Handy",
    })
    config = ClusterConfig.from_dict(raw)
    assert config.device_names == (
        ("192.168.10.128", "Büro-PC"),
        ("192.168.10.92", "Handy"),
    )
    assert config.to_dict()["device_names"] == {
        "192.168.10.92": "Handy",
        "192.168.10.128": "Büro-PC",
    }
    assert ClusterConfig.from_dict(config.to_dict()) == config
    # Reihenfolge der JSON-Schlüssel ändert weder Bytes noch Hash.
    reversed_raw = {
        **raw,
        "device_names": {
            "192.168.10.128": "  Büro-PC  ",
            "192.168.10.92": "Handy",
        },
    }
    assert ClusterConfig.from_dict(reversed_raw).config_hash() == config.config_hash()

    # Alte Payloads ohne Feld bleiben gültig; leere Zuordnung wird nicht geschrieben.
    plain = ClusterConfig.from_dict(cluster_data())
    assert plain.device_names == ()
    assert "device_names" not in plain.to_dict()
    assert ClusterConfig.from_dict({**cluster_data(), "device_names": {}}).device_names == ()


@pytest.mark.parametrize(("names", "needle"), [
    ({"192.168.10.77": "Fremd"}, "nicht in devices"),
    ({"192.168.10.92": ""}, "Länge"),
    ({"192.168.10.92": "x" * 65}, "Länge"),
    ({"192.168.10.92": "a\nb"}, "Steuerzeichen"),
    ({"192.168.10.92": "a\tb"}, "Steuerzeichen"),
    ({"192.168.10.92": 123}, "Zeichenkette"),
    (["nicht", "erlaubt"], "JSON-Objekt"),
])
def test_device_names_reject_invalid_values(names, needle):
    with pytest.raises(ValidationError, match=needle):
        ClusterConfig.from_dict(cluster_data(device_names=names))


def test_with_devices_keeps_names_of_remaining_and_drops_removed():
    config = ClusterConfig.from_dict(cluster_data(device_names={
        "192.168.10.92": "Handy",
        "192.168.10.128": "Büro-PC",
    }))
    reduced = config.with_devices(["192.168.10.128"], 2)
    assert reduced.devices == ("192.168.10.128",)
    assert reduced.device_names == (("192.168.10.128", "Büro-PC"),)
    without_names = config.with_devices(["192.168.10.92"], 2)
    assert without_names.device_names == (("192.168.10.92", "Handy"),)
    renamed = config.with_device_names({"192.168.10.92": "Telefon"}, 2)
    assert renamed.devices == config.devices
    assert renamed.device_names == (("192.168.10.92", "Telefon"),)
    cleared = renamed.with_device_names({}, 3)
    assert cleared.device_names == ()
    assert "device_names" not in cleared.to_dict()
    with pytest.raises(ValidationError, match="größer"):
        config.with_device_names({}, 0)
