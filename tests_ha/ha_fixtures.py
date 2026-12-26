from __future__ import annotations

import pytest

from ha.agentstate import ProbeCheck, ProbeRound
from ha.model import ClusterConfig, NodeConfig, ProbeTarget
from ha.probe import ProbeResult

NODE_ID = "a" * 32
PEER_NODE_ID = "b" * 32
CLUSTER_ID = "c" * 32
PROBE_URL = "https://status.example.test/health"


@pytest.fixture
def make_node():
    def _make(**overrides):
        raw = {
            "node_id": NODE_ID,
            "physical_ip": "192.168.10.11",
            "lan_interface": "enp1s0",
            "tunnel_interface": "awglan",
            "tunnel_file": "/etc/awg-lan-panel/awglan.conf",
            "base_priority": 150,
            "lan_cidr": "192.168.10.0/24",
            "peer_ip": "192.168.10.12",
            "peer_node_id": PEER_NODE_ID,
        }
        raw.update(overrides)
        return NodeConfig.from_dict(raw)

    return _make


@pytest.fixture
def make_cluster():
    def _make(**overrides):
        raw = {
            "cluster_id": CLUSTER_ID,
            "revision": 3,
            "vip": "192.168.10.200",
            "vrid": 51,
            "devices": ["192.168.10.50"],
            "probe_targets": [
                {"url": PROBE_URL, "expect_contains": "ok"},
            ],
            "probe_interval": 1.0,
            "probe_timeout": 1.5,
            "probe_fall": 2,
            "probe_rise": 2,
            "advert_int": 1.0,
            "switch_hold_seconds": 15.0,
            "auto_return": True,
        }
        raw.update(overrides)
        return ClusterConfig.from_dict(raw)

    return _make


@pytest.fixture
def make_node_obj(make_node):
    return make_node()


@pytest.fixture
def make_cluster_obj(make_cluster):
    return make_cluster()


@pytest.fixture
def make_probe_result():
    def _make(ok=True, *, at=1_000.0, latency_ms=2.5, error=None, status=200, ip="8.8.8.8"):
        if not ok and error is None:
            error = "kaputt"
        return ProbeResult(
            ok=ok,
            checked_at=at,
            latency_ms=latency_ms,
            http_status=status if ok else (status or None),
            resolved_ip=ip,
            bytes_read=2 if ok else 0,
            error=error,
        )

    return _make


@pytest.fixture
def make_probe_round(make_probe_result):
    def _make(ok=True, *, at=1_000.0, url=PROBE_URL, targets=None):
        if targets is None:
            targets = [(url, ok)]
        checks = [
            ProbeCheck(url=target_url, result=make_probe_result(target_ok, at=at))
            for target_url, target_ok in targets
        ]
        return ProbeRound.from_results(started_at=at - 0.1, finished_at=at, checks=checks)

    return _make
