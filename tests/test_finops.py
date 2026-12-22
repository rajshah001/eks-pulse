"""Unit tests for FinOps inventory, quantity parsing, Spot share, and checks."""

from __future__ import annotations

from pathlib import Path

from eks_pulse.collect import collect_dir
from eks_pulse.finops import (
    build_node_inventory,
    check_karpenter_adoption,
    check_kubelet_version_skew,
    check_node_pressure,
    check_spot_share,
    check_underutilized_nodes,
    parse_cpu_millicores,
    parse_memory_bytes,
    run_finops_checks,
)

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"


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


def test_fin005_underutilized_nodes_warns_only_when_both_dimensions_below() -> None:
    nodes = [
        _node("node-idle", cpu_alloc="2000m", mem_alloc="4Gi"),
        _node("node-cpu-heavy", cpu_alloc="2000m", mem_alloc="4Gi"),
        _node("node-mem-heavy", cpu_alloc="2000m", mem_alloc="4Gi"),
    ]
    pods = [
        _scheduled_pod("p-idle", "node-idle", cpu="100m", memory="200Mi"),
        _scheduled_pod("p-cpu", "node-cpu-heavy", cpu="1000m", memory="200Mi"),
        _scheduled_pod("p-mem", "node-mem-heavy", cpu="100m", memory="2Gi"),
    ]
    results = check_underutilized_nodes(build_node_inventory(nodes, pods))
    by_res = {r.resource: r for r in results}

    assert by_res["node/node-idle"].check_id == "FIN-005"
    assert by_res["node/node-idle"].status == "WARN"
    assert by_res["node/node-idle"].severity == "MEDIUM"
    assert by_res["node/node-idle"].category == "finops"
    assert "CPU: 5.0%" in by_res["node/node-idle"].detail
    assert "memory: 4.9%" in by_res["node/node-idle"].detail
    assert by_res["node/node-cpu-heavy"].status == "PASS"
    assert by_res["node/node-cpu-heavy"].severity == "MEDIUM"
    assert by_res["node/node-cpu-heavy"].category == "finops"
    assert by_res["node/node-mem-heavy"].status == "PASS"


def test_fin005_threshold_is_exclusive_and_configurable() -> None:
    nodes = [_node("node-edge", cpu_alloc="1000m", mem_alloc="4Gi")]
    pods = [_scheduled_pod("p1", "node-edge", cpu="200m", memory="200Mi")]
    inventory = build_node_inventory(nodes, pods)

    at_default = check_underutilized_nodes(inventory)[0]
    assert at_default.status == "PASS"
    assert "CPU: 20.0%" in at_default.detail
    assert "memory: 4.9%" in at_default.detail

    raised = check_underutilized_nodes(inventory, min_request_pct=30.0)[0]
    assert raised.status == "WARN"
    assert "30%" in raised.detail


def test_fin005_skips_nodes_reporting_no_allocatable_cpu_or_memory() -> None:
    nodes = [
        _node("node-idle", cpu_alloc="2000m", mem_alloc="4Gi"),
        _node("node-no-capacity", cpu_alloc="0", mem_alloc="0"),
        _node("node-no-cpu", cpu_alloc="0", mem_alloc="4Gi"),
        _node("node-no-memory", cpu_alloc="2000m", mem_alloc="0"),
    ]
    pods = [_scheduled_pod("p1", "node-idle", cpu="100m", memory="200Mi")]
    results = check_underutilized_nodes(build_node_inventory(nodes, pods))
    assert [(r.resource, r.status) for r in results] == [("node/node-idle", "WARN")]


def test_fin005_default_threshold_end_to_end_on_small_cluster_fixture() -> None:
    snapshot = collect_dir(FIXTURE_DIR)
    balanced = "node/ip-10-0-1-10.ec2.internal"  # 25.0% CPU, 25.0% memory
    overcommitted = "node/ip-10-0-2-20.ec2.internal"  # 95.0% CPU, 92.8% memory

    report = run_finops_checks(snapshot)
    fin_ids = [r.check_id for r in report.results if r.check_id.startswith("FIN-")]
    assert fin_ids == ["FIN-002", "FIN-003", "FIN-003", "FIN-005", "FIN-005", "FIN-004", "FIN-004"]
    by_resource = {r.resource: r for r in report.results if r.check_id == "FIN-005"}
    assert by_resource[balanced].status == "PASS"
    assert by_resource[overcommitted].status == "PASS"

    raised = run_finops_checks(snapshot, min_request_pct=30.0)
    by_resource = {r.resource: r for r in raised.results if r.check_id == "FIN-005"}
    assert by_resource[balanced].status == "WARN"
    assert by_resource[overcommitted].status == "PASS"
