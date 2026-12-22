"""FinOps inventory, Spot share analysis, right-sizing hints, and checks."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

from eks_pulse.checks import Result, format_resource_id, sanitize_name
from eks_pulse.collect import ClusterSnapshot

DEFAULT_MIN_SPOT_PCT: float = 60.0
DEFAULT_MAX_REQUEST_PCT: float = 90.0
DEFAULT_MIN_REQUEST_PCT: float = 20.0
UNDERUTILIZED_PCT: float = 25.0

_INSTANCE_TYPE_LABELS = (
    "node.kubernetes.io/instance-type",
    "beta.kubernetes.io/instance-type",
)
_KARPENTER_NODEPOOL_LABEL = "karpenter.sh/nodepool"
_KARPENTER_CAPACITY_LABEL = "karpenter.sh/capacity-type"
_EKS_CAPACITY_LABEL = "eks.amazonaws.com/capacityType"

_TERMINAL_POD_PHASES = frozenset({"Succeeded", "Failed"})
_INACTIVE_EC2_STATES = frozenset({"terminated", "shutting-down"})

_QUANTITY_RE = re.compile(r"^\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)\s*([A-Za-z]*)\s*$")
_KUBELET_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)")
_EC2_ID_RE = re.compile(r"(i-[0-9a-fA-F]+)$")

_CPU_SUFFIX_TO_MILLICORES: dict[str, float] = {
    "": 1000.0,
    "n": 1e-6,
    "u": 1e-3,
    "m": 1.0,
    "k": 1e6,
    "M": 1e9,
    "G": 1e12,
    "T": 1e15,
    "P": 1e18,
    "E": 1e21,
}

_MEMORY_SUFFIX_TO_BYTES: dict[str, float] = {
    "": 1.0,
    "m": 1e-3,
    "k": 1e3,
    "M": 1e6,
    "G": 1e9,
    "T": 1e12,
    "P": 1e15,
    "E": 1e18,
    "Ki": float(1024),
    "Mi": float(1024**2),
    "Gi": float(1024**3),
    "Ti": float(1024**4),
    "Pi": float(1024**5),
    "Ei": float(1024**6),
}


@dataclass(frozen=True)
class NodeInventory:
    """Per-node instance metadata, utilization ratios, and right-sizing hint."""

    name: str
    instance_type: str
    nodepool: str | None
    capacity_type: str
    kubelet_version: str
    cpu_requested_millicores: float
    cpu_allocatable_millicores: float
    cpu_request_pct: float
    memory_requested_bytes: float
    memory_allocatable_bytes: float
    memory_request_pct: float
    right_sizing_hint: str


@dataclass(frozen=True)
class SpotSummary:
    """Spot vs On-Demand instance counts from EC2 describe-instances JSON."""

    total_instances: int
    spot_instances: int
    on_demand_instances: int
    spot_share_pct: float


@dataclass(frozen=True)
class FinOpsReport:
    """Combined FinOps inventory, Spot summary, and check results."""

    node_inventory: list[NodeInventory]
    spot_summary: SpotSummary | None
    instance_type_counts: dict[str, int]
    nodepool_counts: dict[str, int]
    results: list[Result]


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def parse_cpu_millicores(value: Any) -> float:
    """Parse a Kubernetes CPU quantity into millicores (returns 0.0 if invalid)."""
    if isinstance(value, bool) or value is None:
        return 0.0
    if isinstance(value, (int, float)):
        return max(0.0, float(value) * 1000.0)
    if not isinstance(value, str):
        return 0.0

    match = _QUANTITY_RE.match(value)
    if not match:
        return 0.0
    num = float(match.group(1))
    suffix = match.group(2)
    factor = _CPU_SUFFIX_TO_MILLICORES.get(suffix)
    if factor is None or num < 0:
        return 0.0
    return num * factor


def parse_memory_bytes(value: Any) -> float:
    """Parse a Kubernetes memory quantity into bytes (returns 0.0 if invalid)."""
    if isinstance(value, bool) or value is None:
        return 0.0
    if isinstance(value, (int, float)):
        return max(0.0, float(value))
    if not isinstance(value, str):
        return 0.0

    match = _QUANTITY_RE.match(value)
    if not match:
        return 0.0
    num = float(match.group(1))
    suffix = match.group(2)
    factor = _MEMORY_SUFFIX_TO_BYTES.get(suffix)
    if factor is None or num < 0:
        return 0.0
    return num * factor


def parse_kubelet_minor(version: Any) -> tuple[int, int] | None:
    """Extract (major, minor) integer tuple from a Kubernetes kubeletVersion string."""
    if not isinstance(version, str):
        return None
    match = _KUBELET_VERSION_RE.match(version.strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def _extract_ec2_instance_id(provider_id: Any) -> str | None:
    if not isinstance(provider_id, str):
        return None
    match = _EC2_ID_RE.search(provider_id.strip())
    return match.group(1) if match else None


def _pod_effective_requests(pod: dict[str, Any]) -> tuple[float, float]:
    """Return effective (cpu_millicores, memory_bytes) requested by an active pod."""
    status = _as_dict(pod.get("status"))
    if status.get("phase") in _TERMINAL_POD_PHASES:
        return 0.0, 0.0

    spec = _as_dict(pod.get("spec"))
    cpu_sum = 0.0
    mem_sum = 0.0
    for container in _as_list(spec.get("containers")):
        if not isinstance(container, dict):
            continue
        req = _as_dict(_as_dict(container.get("resources")).get("requests"))
        cpu_sum += parse_cpu_millicores(req.get("cpu"))
        mem_sum += parse_memory_bytes(req.get("memory"))

    init_cpu_max = 0.0
    init_mem_max = 0.0
    for container in _as_list(spec.get("initContainers")):
        if not isinstance(container, dict):
            continue
        req = _as_dict(_as_dict(container.get("resources")).get("requests"))
        init_cpu_max = max(init_cpu_max, parse_cpu_millicores(req.get("cpu")))
        init_mem_max = max(init_mem_max, parse_memory_bytes(req.get("memory")))

    overhead = _as_dict(spec.get("overhead"))
    overhead_cpu = parse_cpu_millicores(overhead.get("cpu"))
    overhead_mem = parse_memory_bytes(overhead.get("memory"))

    return (
        max(cpu_sum, init_cpu_max) + overhead_cpu,
        max(mem_sum, init_mem_max) + overhead_mem,
    )


def _right_sizing_hint(
    cpu_pct: float,
    mem_pct: float,
    cpu_alloc: float,
    mem_alloc: float,
    max_request_pct: float = DEFAULT_MAX_REQUEST_PCT,
) -> str:
    if cpu_alloc <= 0 and mem_alloc <= 0:
        return "missing allocatable capacity"
    if cpu_pct > max_request_pct or mem_pct > max_request_pct:
        return "overcommitted (>90%); scale out or use larger instance"
    if (
        cpu_alloc > 0
        and mem_alloc > 0
        and cpu_pct < UNDERUTILIZED_PCT
        and mem_pct < UNDERUTILIZED_PCT
    ):
        return "underutilized (<25%); candidate for consolidation or smaller instance"
    return "balanced"


def _ec2_lifecycle_map(ec2_instances: list[dict[str, Any]] | None) -> dict[str, str]:
    mapping: dict[str, str] = {}
    if not ec2_instances:
        return mapping
    for inst in ec2_instances:
        instance_id = inst.get("InstanceId")
        if not isinstance(instance_id, str) or not instance_id:
            continue
        lifecycle = inst.get("InstanceLifecycle")
        if isinstance(lifecycle, str) and lifecycle.lower() == "spot":
            mapping[instance_id] = "spot"
        else:
            mapping[instance_id] = "on-demand"
    return mapping


def _resolve_capacity_type(
    labels: dict[str, Any],
    provider_id: Any,
    lifecycle_map: dict[str, str],
) -> str:
    raw = labels.get(_KARPENTER_CAPACITY_LABEL) or labels.get(_EKS_CAPACITY_LABEL)
    if isinstance(raw, str) and raw.strip():
        normalized = raw.strip().lower().replace("_", "-")
        if normalized in {"spot", "on-demand"}:
            return normalized
        return sanitize_name(normalized, fallback="unknown")
    instance_id = _extract_ec2_instance_id(provider_id)
    if instance_id and instance_id in lifecycle_map:
        return lifecycle_map[instance_id]
    return "unknown"


def build_node_inventory(
    nodes: list[dict[str, Any]],
    pods: list[dict[str, Any]],
    ec2_instances: list[dict[str, Any]] | None = None,
    *,
    max_request_pct: float = DEFAULT_MAX_REQUEST_PCT,
) -> list[NodeInventory]:
    """Build per-node instance inventory and requested-vs-allocatable ratios."""
    pod_requests_by_node: dict[str, list[float]] = {}
    for pod in pods:
        spec = _as_dict(pod.get("spec"))
        node_name = spec.get("nodeName")
        if not isinstance(node_name, str) or not node_name:
            continue
        cpu_m, mem_b = _pod_effective_requests(pod)
        totals = pod_requests_by_node.setdefault(node_name, [0.0, 0.0])
        totals[0] += cpu_m
        totals[1] += mem_b

    lifecycle_map = _ec2_lifecycle_map(ec2_instances)
    inventory: list[NodeInventory] = []

    for node in nodes:
        meta = _as_dict(node.get("metadata"))
        raw_name = meta.get("name")
        safe_name = sanitize_name(raw_name, fallback="unknown-node")
        labels = _as_dict(meta.get("labels"))
        spec = _as_dict(node.get("spec"))
        status = _as_dict(node.get("status"))

        instance_type_raw = None
        for label_key in _INSTANCE_TYPE_LABELS:
            if labels.get(label_key):
                instance_type_raw = labels[label_key]
                break
        instance_type = sanitize_name(instance_type_raw, fallback="unknown")

        nodepool_raw = labels.get(_KARPENTER_NODEPOOL_LABEL)
        nodepool = (
            sanitize_name(nodepool_raw, fallback="unknown")
            if isinstance(nodepool_raw, str) and nodepool_raw.strip()
            else None
        )

        capacity_type = _resolve_capacity_type(labels, spec.get("providerID"), lifecycle_map)

        node_info = _as_dict(status.get("nodeInfo"))
        kubelet_raw = node_info.get("kubeletVersion")
        kubelet_version = sanitize_name(kubelet_raw, fallback="unknown")

        allocatable = _as_dict(status.get("allocatable")) or _as_dict(status.get("capacity"))
        cpu_alloc = parse_cpu_millicores(allocatable.get("cpu"))
        mem_alloc = parse_memory_bytes(allocatable.get("memory"))

        req_totals = (
            pod_requests_by_node.get(raw_name, [0.0, 0.0])
            if isinstance(raw_name, str)
            else [0.0, 0.0]
        )
        cpu_req, mem_req = req_totals[0], req_totals[1]

        cpu_pct = round((cpu_req / cpu_alloc) * 100.0, 1) if cpu_alloc > 0 else 0.0
        mem_pct = round((mem_req / mem_alloc) * 100.0, 1) if mem_alloc > 0 else 0.0

        hint = _right_sizing_hint(
            cpu_pct,
            mem_pct,
            cpu_alloc,
            mem_alloc,
            max_request_pct=max_request_pct,
        )

        inventory.append(
            NodeInventory(
                name=safe_name,
                instance_type=instance_type,
                nodepool=nodepool,
                capacity_type=capacity_type,
                kubelet_version=kubelet_version,
                cpu_requested_millicores=round(cpu_req, 1),
                cpu_allocatable_millicores=round(cpu_alloc, 1),
                cpu_request_pct=cpu_pct,
                memory_requested_bytes=mem_req,
                memory_allocatable_bytes=mem_alloc,
                memory_request_pct=mem_pct,
                right_sizing_hint=hint,
            )
        )

    return inventory


def compute_spot_share(ec2_instances: list[dict[str, Any]] | None) -> SpotSummary | None:
    """Calculate Spot vs On-Demand share from active EC2 describe-instances records."""
    if ec2_instances is None:
        return None

    active = 0
    spot = 0
    for inst in ec2_instances:
        state = _as_dict(inst.get("State"))
        state_name = state.get("Name")
        if isinstance(state_name, str) and state_name.lower() in _INACTIVE_EC2_STATES:
            continue
        active += 1
        lifecycle = inst.get("InstanceLifecycle")
        if isinstance(lifecycle, str) and lifecycle.lower() == "spot":
            spot += 1

    on_demand = active - spot
    spot_pct = round((spot / active) * 100.0, 1) if active > 0 else 0.0
    return SpotSummary(
        total_instances=active,
        spot_instances=spot,
        on_demand_instances=on_demand,
        spot_share_pct=spot_pct,
    )


def check_karpenter_adoption(
    nodes: list[dict[str, Any]],
    *,
    expect_karpenter: bool = False,
) -> list[Result]:
    """FIN-001: Flag when --expect-karpenter is set and no node carries karpenter.sh/nodepool."""
    if not expect_karpenter:
        return []

    resource_id = "cluster/karpenter"
    if not nodes:
        return [
            Result(
                check_id="FIN-001",
                severity="MEDIUM",
                resource=resource_id,
                status="WARN",
                detail="Cluster has no nodes to check for karpenter.sh/nodepool labels.",
                category="finops",
            )
        ]

    karpenter_nodes = 0
    for node in nodes:
        labels = _as_dict(_as_dict(node.get("metadata")).get("labels"))
        val = labels.get(_KARPENTER_NODEPOOL_LABEL)
        if isinstance(val, str) and val.strip():
            karpenter_nodes += 1

    if karpenter_nodes == 0:
        return [
            Result(
                check_id="FIN-001",
                severity="MEDIUM",
                resource=resource_id,
                status="FAIL",
                detail=(
                    "No node carries a karpenter.sh/nodepool label (--expect-karpenter is enabled)."
                ),
                category="finops",
            )
        ]

    return [
        Result(
            check_id="FIN-001",
            severity="MEDIUM",
            resource=resource_id,
            status="PASS",
            detail=(f"{karpenter_nodes}/{len(nodes)} node(s) carry a karpenter.sh/nodepool label."),
            category="finops",
        )
    ]


def check_spot_share(
    ec2_instances: list[dict[str, Any]] | None,
    *,
    min_spot_pct: float = DEFAULT_MIN_SPOT_PCT,
) -> list[Result]:
    """FIN-002: Flag when EC2 Spot instance share is below threshold."""
    summary = compute_spot_share(ec2_instances)
    if summary is None:
        return []

    resource_id = "cluster/ec2-spot"
    if summary.total_instances == 0:
        return [
            Result(
                check_id="FIN-002",
                severity="MEDIUM",
                resource=resource_id,
                status="WARN",
                detail="No active EC2 instances found in ec2_instances.json.",
                category="finops",
            )
        ]

    if summary.spot_share_pct < min_spot_pct:
        return [
            Result(
                check_id="FIN-002",
                severity="MEDIUM",
                resource=resource_id,
                status="FAIL",
                detail=(
                    f"Spot instance share is {summary.spot_share_pct:.1f}% "
                    f"({summary.spot_instances}/{summary.total_instances}), "
                    f"below the {min_spot_pct:.0f}% threshold."
                ),
                category="finops",
            )
        ]

    return [
        Result(
            check_id="FIN-002",
            severity="MEDIUM",
            resource=resource_id,
            status="PASS",
            detail=(
                f"Spot instance share is {summary.spot_share_pct:.1f}% "
                f"({summary.spot_instances}/{summary.total_instances}), "
                f"meeting the {min_spot_pct:.0f}% threshold."
            ),
            category="finops",
        )
    ]


def check_node_pressure(
    nodes: list[dict[str, Any]],
    pods: list[dict[str, Any]],
    *,
    max_request_pct: float = DEFAULT_MAX_REQUEST_PCT,
    inventory: list[NodeInventory] | None = None,
) -> list[Result]:
    """FIN-003: Flag nodes with requested CPU or memory above 90% of allocatable."""
    node_items = (
        inventory
        if inventory is not None
        else build_node_inventory(nodes, pods, max_request_pct=max_request_pct)
    )
    results: list[Result] = []
    for item in node_items:
        resource_id = format_resource_id("node", item.name)
        if item.cpu_allocatable_millicores <= 0 and item.memory_allocatable_bytes <= 0:
            results.append(
                Result(
                    check_id="FIN-003",
                    severity="HIGH",
                    resource=resource_id,
                    status="WARN",
                    detail="Node does not report allocatable CPU or memory.",
                    category="finops",
                )
            )
            continue

        if item.cpu_request_pct > max_request_pct or item.memory_request_pct > max_request_pct:
            results.append(
                Result(
                    check_id="FIN-003",
                    severity="HIGH",
                    resource=resource_id,
                    status="FAIL",
                    detail=(
                        f"Requested resources exceed {max_request_pct:.0f}% of allocatable "
                        f"(CPU: {item.cpu_request_pct:.1f}%, "
                        f"memory: {item.memory_request_pct:.1f}%)."
                    ),
                    category="finops",
                )
            )
        else:
            results.append(
                Result(
                    check_id="FIN-003",
                    severity="HIGH",
                    resource=resource_id,
                    status="PASS",
                    detail=(
                        f"Requested resources within {max_request_pct:.0f}% threshold "
                        f"(CPU: {item.cpu_request_pct:.1f}%, "
                        f"memory: {item.memory_request_pct:.1f}%)."
                    ),
                    category="finops",
                )
            )
    return results


def check_kubelet_version_skew(nodes: list[dict[str, Any]]) -> list[Result]:
    """FIN-004: Flag nodes whose kubelet minor version lags the newest node."""
    parsed_nodes: list[tuple[str, str, tuple[int, int] | None]] = []
    newest: tuple[int, int] | None = None

    for node in nodes:
        meta = _as_dict(node.get("metadata"))
        safe_name = sanitize_name(meta.get("name"), fallback="unknown-node")
        node_info = _as_dict(_as_dict(node.get("status")).get("nodeInfo"))
        raw_version = node_info.get("kubeletVersion")
        safe_version = sanitize_name(raw_version, fallback="unknown")
        parsed = parse_kubelet_minor(raw_version)
        if parsed is not None and (newest is None or parsed > newest):
            newest = parsed
        parsed_nodes.append((safe_name, safe_version, parsed))

    results: list[Result] = []
    for safe_name, safe_version, parsed in parsed_nodes:
        resource_id = format_resource_id("node", safe_name)
        if parsed is None or newest is None:
            results.append(
                Result(
                    check_id="FIN-004",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="WARN",
                    detail="Node kubeletVersion is missing or unparseable.",
                    category="finops",
                )
            )
            continue

        newest_major, newest_minor = newest
        major, minor = parsed
        if major < newest_major or (major == newest_major and minor < newest_minor):
            skew = newest_minor - minor if major == newest_major else None
            skew_text = (
                f"by {skew} minor version(s)"
                if skew is not None
                else f"across major versions ({major}.{minor} vs {newest_major}.{newest_minor})"
            )
            results.append(
                Result(
                    check_id="FIN-004",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="FAIL",
                    detail=(
                        f"Kubelet version {safe_version} lags newest node minor "
                        f"v{newest_major}.{newest_minor} {skew_text}."
                    ),
                    category="finops",
                )
            )
        else:
            results.append(
                Result(
                    check_id="FIN-004",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="PASS",
                    detail=(
                        f"Kubelet version {safe_version} matches newest node minor "
                        f"v{newest_major}.{newest_minor}."
                    ),
                    category="finops",
                )
            )
    return results


def check_underutilized_nodes(
    inventory: list[NodeInventory],
    *,
    min_request_pct: float = DEFAULT_MIN_REQUEST_PCT,
) -> list[Result]:
    """FIN-005: Flag nodes whose requested CPU and memory are both below 20% of allocatable.

    Nodes reporting no allocatable CPU or memory are skipped: a missing ratio reads as
    0.0% rather than a measurement, and FIN-003 already reports nodes with no capacity.
    """
    results: list[Result] = []
    for item in inventory:
        if item.cpu_allocatable_millicores <= 0 or item.memory_allocatable_bytes <= 0:
            continue

        resource_id = format_resource_id("node", item.name)
        if item.cpu_request_pct < min_request_pct and item.memory_request_pct < min_request_pct:
            results.append(
                Result(
                    check_id="FIN-005",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="WARN",
                    detail=(
                        f"Requested resources below {min_request_pct:.0f}% of allocatable "
                        f"for both CPU and memory (CPU: {item.cpu_request_pct:.1f}%, "
                        f"memory: {item.memory_request_pct:.1f}%)."
                    ),
                    category="finops",
                )
            )
        else:
            results.append(
                Result(
                    check_id="FIN-005",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="PASS",
                    detail=(
                        f"Requested resources at or above {min_request_pct:.0f}% of allocatable "
                        f"for CPU or memory (CPU: {item.cpu_request_pct:.1f}%, "
                        f"memory: {item.memory_request_pct:.1f}%)."
                    ),
                    category="finops",
                )
            )
    return results


def run_finops_checks(
    snapshot: ClusterSnapshot,
    *,
    expect_karpenter: bool = False,
    min_spot_pct: float = DEFAULT_MIN_SPOT_PCT,
    max_request_pct: float = DEFAULT_MAX_REQUEST_PCT,
    min_request_pct: float = DEFAULT_MIN_REQUEST_PCT,
) -> FinOpsReport:
    """Compute FinOps inventory, Spot share, right-sizing hints, and check results."""
    inventory = build_node_inventory(
        snapshot.nodes,
        snapshot.pods,
        snapshot.ec2_instances,
        max_request_pct=max_request_pct,
    )
    spot_summary = compute_spot_share(snapshot.ec2_instances)

    instance_type_counts = dict(sorted(Counter(n.instance_type for n in inventory).items()))
    nodepool_counts = dict(sorted(Counter(n.nodepool or "unmanaged" for n in inventory).items()))

    results: list[Result] = []
    results.extend(check_karpenter_adoption(snapshot.nodes, expect_karpenter=expect_karpenter))
    results.extend(check_spot_share(snapshot.ec2_instances, min_spot_pct=min_spot_pct))
    results.extend(
        check_node_pressure(
            snapshot.nodes,
            snapshot.pods,
            max_request_pct=max_request_pct,
            inventory=inventory,
        )
    )
    results.extend(check_underutilized_nodes(inventory, min_request_pct=min_request_pct))
    results.extend(check_kubelet_version_skew(snapshot.nodes))

    return FinOpsReport(
        node_inventory=inventory,
        spot_summary=spot_summary,
        instance_type_counts=instance_type_counts,
        nodepool_counts=nodepool_counts,
        results=results,
    )
