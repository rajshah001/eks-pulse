"""Unit tests for FinOps inventory, quantity parsing, Spot share, and checks."""

from __future__ import annotations

from eks_pulse.finops import (
    build_node_inventory,
    check_karpenter_adoption,
    check_kubelet_version_skew,
    check_node_pressure,
    check_spot_share,
    parse_cpu_millicores,
    parse_memory_bytes,
)


def _node(
    name: str,
    *,
    instance_type: str = "m6i.large",
    nodepool: str | None = None,
    kubelet: str = "v1.31.2-eks-0000001",
    cpu_alloc: str = "2000m",
    mem_alloc: str = "4Gi",
    provider_id: str | None = None,
) -> dict:
    labels = {"node.kubernetes.io/instance-type": instance_type}
    if nodepool is not None:
        labels["karpenter.sh/nodepool"] = nodepool
    spec = {"providerID": provider_id} if provider_id else {}
    return {
        "metadata": {"name": name, "labels": labels},
        "spec": spec,
        "status": {
            "allocatable": {"cpu": cpu_alloc, "memory": mem_alloc},
            "nodeInfo": {"kubeletVersion": kubelet},
        },
    }


def _scheduled_pod(
    name: str,
    node_name: str,
    *,
    cpu: str = "200m",
    memory: str = "256Mi",
    phase: str = "Running",
) -> dict:
    return {
        "metadata": {"name": name, "namespace": "default"},
        "spec": {
            "nodeName": node_name,
            "containers": [
                {"name": "app", "resources": {"requests": {"cpu": cpu, "memory": memory}}}
            ],
        },
        "status": {"phase": phase},
    }


def test_quantity_parsers_handle_standard_k8s_units() -> None:
    assert parse_cpu_millicores("500m") == 500.0
    assert parse_cpu_millicores("2") == 2000.0
    assert parse_cpu_millicores("1.5") == 1500.0
    assert parse_cpu_millicores("invalid") == 0.0
    assert parse_cpu_millicores(True) == 0.0

    assert parse_memory_bytes("1Ki") == 1024.0
    assert parse_memory_bytes("256Mi") == 256.0 * 1024**2
    assert parse_memory_bytes("4Gi") == 4.0 * 1024**3
    assert parse_memory_bytes("1000M") == 1e9
    assert parse_memory_bytes("invalid") == 0.0


def test_fin001_karpenter_adoption_both_outcomes() -> None:
    with_karpenter = [_node("n1", nodepool="general")]
    without_karpenter = [_node("n1", nodepool=None)]

    assert check_karpenter_adoption(without_karpenter, expect_karpenter=False) == []

    pass_res = check_karpenter_adoption(with_karpenter, expect_karpenter=True)
    assert len(pass_res) == 1
    assert pass_res[0].check_id == "FIN-001"
    assert pass_res[0].status == "PASS"

    fail_res = check_karpenter_adoption(without_karpenter, expect_karpenter=True)
    assert len(fail_res) == 1
    assert fail_res[0].status == "FAIL"

    warn_res = check_karpenter_adoption([], expect_karpenter=True)
    assert len(warn_res) == 1
    assert warn_res[0].status == "WARN"


def test_fin002_spot_share_both_outcomes_and_terminated_ignored() -> None:
    assert check_spot_share(None) == []

    high_spot = [
        {"InstanceId": "i-1", "InstanceLifecycle": "spot", "State": {"Name": "running"}},
        {"InstanceId": "i-2", "InstanceLifecycle": "spot", "State": {"Name": "running"}},
        {"InstanceId": "i-3", "State": {"Name": "running"}},
        {"InstanceId": "i-4", "State": {"Name": "terminated"}},
    ]
    pass_res = check_spot_share(high_spot, min_spot_pct=60.0)
    assert len(pass_res) == 1
    assert pass_res[0].check_id == "FIN-002"
    assert pass_res[0].status == "PASS"
    assert "66.7%" in pass_res[0].detail

    low_spot = [
        {"InstanceId": "i-1", "InstanceLifecycle": "spot", "State": {"Name": "running"}},
        {"InstanceId": "i-2", "State": {"Name": "running"}},
    ]
    fail_res = check_spot_share(low_spot, min_spot_pct=60.0)
    assert len(fail_res) == 1
    assert fail_res[0].status == "FAIL"
    assert "50.0%" in fail_res[0].detail


def test_fin003_node_pressure_both_outcomes_and_ignores_terminal_pods() -> None:
    nodes = [
        _node("node-ok", cpu_alloc="2000m", mem_alloc="4Gi"),
        _node("node-hot", cpu_alloc="1000m", mem_alloc="2Gi"),
    ]
    pods = [
        _scheduled_pod("p1", "node-ok", cpu="500m", memory="1Gi"),
        _scheduled_pod("p-done", "node-ok", cpu="1800m", memory="3Gi", phase="Succeeded"),
        _scheduled_pod("p2", "node-hot", cpu="950m", memory="512Mi"),
    ]
    results = check_node_pressure(nodes, pods)
    by_res = {r.resource: r for r in results}
    assert by_res["node/node-ok"].status == "PASS"
    assert by_res["node/node-hot"].status == "FAIL"
    assert by_res["node/node-hot"].severity == "HIGH"


def test_fin004_kubelet_version_skew_both_outcomes() -> None:
    nodes = [
        _node("node-new", kubelet="v1.31.4-eks-1111111"),
        _node("node-same-minor", kubelet="v1.31.0-eks-1111111"),
        _node("node-old", kubelet="v1.29.8-eks-1111111"),
        _node("node-unknown", kubelet=""),
    ]
    results = check_kubelet_version_skew(nodes)
    by_res = {r.resource: r for r in results}
    assert by_res["node/node-new"].status == "PASS"
    assert by_res["node/node-same-minor"].status == "PASS"
    assert by_res["node/node-old"].status == "FAIL"
    assert "2 minor version" in by_res["node/node-old"].detail
    assert by_res["node/node-unknown"].status == "WARN"


def test_build_node_inventory_right_sizing_hints_and_ec2_capacity() -> None:
    nodes = [
        _node(
            "node-idle",
            nodepool="spot-pool",
            cpu_alloc="4000m",
            mem_alloc="8Gi",
            provider_id="aws:///us-east-1a/i-000000000000000aa",
        ),
        _node("node-balanced", cpu_alloc="2000m", mem_alloc="4Gi"),
        _node("node-hot", cpu_alloc="1000m", mem_alloc="1Gi"),
    ]
    pods = [
        _scheduled_pod("p-idle", "node-idle", cpu="200m", memory="256Mi"),
        _scheduled_pod("p-bal", "node-balanced", cpu="1000m", memory="2Gi"),
        _scheduled_pod("p-hot", "node-hot", cpu="500m", memory="980Mi"),
    ]
    ec2 = [{"InstanceId": "i-000000000000000aa", "InstanceLifecycle": "spot"}]
    inventory = build_node_inventory(nodes, pods, ec2)
    by_name = {item.name: item for item in inventory}

    assert by_name["node-idle"].capacity_type == "spot"
    assert by_name["node-idle"].nodepool == "spot-pool"
    assert "underutilized" in by_name["node-idle"].right_sizing_hint
    assert by_name["node-balanced"].right_sizing_hint == "balanced"
    assert "overcommitted" in by_name["node-hot"].right_sizing_hint
