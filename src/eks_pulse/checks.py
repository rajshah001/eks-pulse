"""Pure Kubernetes security posture checks and name-sanitizing helpers."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from typing import Any, Literal

from eks_pulse.collect import ClusterSnapshot

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
Status = Literal["PASS", "FAIL", "WARN"]
Category = Literal["security", "finops"]

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_UNSAFE_NAME_CHARS_RE = re.compile(r"[^A-Za-z0-9._:@-]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")
_WHITESPACE_RE = re.compile(r"\s+")

_SYSTEM_NAMESPACES = frozenset({"kube-system", "kube-public", "kube-node-lease"})
DEFAULT_SYSTEM_NAMESPACES: frozenset[str] = _SYSTEM_NAMESPACES
_ENFORCE_LABEL = "pod-security.kubernetes.io/enforce"
_VALID_SAFE_PSA_LEVELS = frozenset({"baseline", "restricted"})
_TERMINAL_POD_PHASES = frozenset({"Succeeded", "Failed"})
_IMDS_IPV4 = ipaddress.IPv4Address("169.254.169.254")
_IMDS_IPV6 = ipaddress.IPv6Address("fd00:ec2::254")
_IMDS_PORT = 80
_CNI_NAMESPACES = frozenset({"kube-system", "calico-system", "cilium", "tigera-operator"})


@dataclass(frozen=True)
class Result:
    """Single check evaluation outcome for a Kubernetes or FinOps resource."""

    check_id: str
    severity: Severity
    resource: str
    status: Status
    detail: str
    category: Category = "security"
    remediation: str | None = None


CHECK_DESCRIPTIONS: dict[str, tuple[Category, Severity, str]] = {
    "SEC-001": ("security", "CRITICAL", "Privileged container detected"),
    "SEC-002": ("security", "HIGH", "Pod enables hostNetwork, hostPID, or hostIPC"),
    "SEC-003": ("security", "HIGH", "Container missing runAsNonRoot or non-zero runAsUser"),
    "SEC-004": ("security", "HIGH", "Container missing allowPrivilegeEscalation: false"),
    "SEC-005": ("security", "MEDIUM", "Container missing resources.limits"),
    "SEC-006": (
        "security",
        "MEDIUM",
        "Pod uses default ServiceAccount without automountServiceAccountToken: false",
    ),
    "SEC-007": (
        "security",
        "MEDIUM",
        "Namespace missing pod-security.kubernetes.io/enforce label",
    ),
    "SEC-008": (
        "security",
        "CRITICAL",
        "ClusterRoleBinding grants cluster-admin or system:masters to non-system subject",
    ),
    "SEC-066": (
        "security",
        "HIGH",
        "Workload namespace lacks default-deny NetworkPolicy or AWS IMDS "
        "(169.254.169.254/32) egress protection",
    ),
    "FIN-001": (
        "finops",
        "MEDIUM",
        "No node carries karpenter.sh/nodepool label when --expect-karpenter is set",
    ),
    "FIN-002": ("finops", "MEDIUM", "EC2 Spot instance share below threshold"),
    "FIN-003": (
        "finops",
        "HIGH",
        "Node requested CPU or memory exceeds 90% of allocatable capacity",
    ),
    "FIN-004": ("finops", "MEDIUM", "Node kubelet minor version lags newest node"),
}


def sanitize_name(
    value: Any,
    *,
    fallback: str = "unknown",
    max_len: int = 128,
) -> str:
    """Normalize an untrusted Kubernetes identifier into a safe, single-segment label.

    Strips ANSI escape sequences and control characters, replaces path separators
    and unsafe characters with underscores, and truncates to ``max_len``.
    """
    if not isinstance(value, str):
        return fallback

    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = _CONTROL_CHARS_RE.sub("_", cleaned)
    cleaned = _UNSAFE_NAME_CHARS_RE.sub("_", cleaned.strip())
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned).strip("_")
    if not cleaned:
        return fallback
    if max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip("_") or fallback
    return cleaned


def sanitize_text(value: Any, *, max_len: int = 256) -> str:
    """Strip ANSI escapes and control characters from human-readable text."""
    if not isinstance(value, str):
        return ""

    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    if max_len > 0 and len(cleaned) > max_len:
        if max_len <= 3:
            return cleaned[:max_len]
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def format_resource_id(*parts: Any, fallback: str = "unknown") -> str:
    """Join sanitized identifier segments with '/'."""
    return "/".join(sanitize_name(part, fallback=fallback) for part in parts)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _pod_meta(pod: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    meta = _as_dict(pod.get("metadata"))
    namespace = sanitize_name(meta.get("namespace"), fallback="default")
    name = sanitize_name(meta.get("name"), fallback="unknown-pod")
    spec = _as_dict(pod.get("spec"))
    return namespace, name, spec


def _iter_pod_containers(
    pod: dict[str, Any],
) -> Iterator[tuple[str, dict[str, Any], dict[str, Any]]]:
    """Yield (resource_id, container_dict, pod_spec) for all containers in a pod."""
    namespace, pod_name, spec = _pod_meta(pod)
    groups: tuple[tuple[str, str], ...] = (
        ("containers", ""),
        ("initContainers", "init:"),
        ("ephemeralContainers", "ephemeral:"),
    )
    for field, prefix in groups:
        for idx, raw_container in enumerate(_as_list(spec.get(field))):
            if not isinstance(raw_container, dict):
                continue
            raw_name = raw_container.get("name")
            ctr_label = sanitize_name(raw_name, fallback=f"container-{idx}")
            segment = f"{prefix}{ctr_label}" if prefix else ctr_label
            resource_id = format_resource_id(namespace, pod_name, segment)
            yield resource_id, raw_container, spec


def check_privileged_containers(pods: list[dict[str, Any]]) -> list[Result]:
    """SEC-001: Flag containers running with securityContext.privileged=true."""
    results: list[Result] = []
    for pod in pods:
        for resource_id, container, _ in _iter_pod_containers(pod):
            sec_ctx = _as_dict(container.get("securityContext"))
            if sec_ctx.get("privileged") is True:
                results.append(
                    Result(
                        check_id="SEC-001",
                        severity="CRITICAL",
                        resource=resource_id,
                        status="FAIL",
                        detail="Container sets securityContext.privileged=true.",
                        category="security",
                    )
                )
            else:
                results.append(
                    Result(
                        check_id="SEC-001",
                        severity="CRITICAL",
                        resource=resource_id,
                        status="PASS",
                        detail="Container is not privileged.",
                        category="security",
                    )
                )
    return results


def check_host_namespaces(pods: list[dict[str, Any]]) -> list[Result]:
    """SEC-002: Flag pods setting hostNetwork, hostPID, or hostIPC to true."""
    results: list[Result] = []
    for pod in pods:
        namespace, pod_name, spec = _pod_meta(pod)
        resource_id = format_resource_id(namespace, pod_name)
        enabled = [flag for flag in ("hostNetwork", "hostPID", "hostIPC") if spec.get(flag) is True]
        if enabled:
            flags_str = ", ".join(enabled)
            results.append(
                Result(
                    check_id="SEC-002",
                    severity="HIGH",
                    resource=resource_id,
                    status="FAIL",
                    detail=f"Pod enables host namespace sharing: {flags_str}.",
                    category="security",
                )
            )
        else:
            results.append(
                Result(
                    check_id="SEC-002",
                    severity="HIGH",
                    resource=resource_id,
                    status="PASS",
                    detail="Pod does not enable hostNetwork, hostPID, or hostIPC.",
                    category="security",
                )
            )
    return results


def _is_positive_uid(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def check_run_as_non_root(pods: list[dict[str, Any]]) -> list[Result]:
    """SEC-003: Flag containers without runAsNonRoot=true or a non-zero runAsUser."""
    results: list[Result] = []
    for pod in pods:
        for resource_id, container, spec in _iter_pod_containers(pod):
            pod_sc = _as_dict(spec.get("securityContext"))
            ctr_sc = _as_dict(container.get("securityContext"))

            run_as_non_root = (
                ctr_sc["runAsNonRoot"]
                if "runAsNonRoot" in ctr_sc and ctr_sc["runAsNonRoot"] is not None
                else pod_sc.get("runAsNonRoot")
            )
            run_as_user = (
                ctr_sc["runAsUser"]
                if "runAsUser" in ctr_sc and ctr_sc["runAsUser"] is not None
                else pod_sc.get("runAsUser")
            )

            explicit_root = (
                isinstance(run_as_user, int)
                and not isinstance(run_as_user, bool)
                and run_as_user == 0
            )
            has_non_root = (run_as_non_root is True and not explicit_root) or (
                _is_positive_uid(run_as_user) and run_as_non_root is not False
            )

            if has_non_root:
                results.append(
                    Result(
                        check_id="SEC-003",
                        severity="HIGH",
                        resource=resource_id,
                        status="PASS",
                        detail="Container enforces non-root execution via runAsNonRoot/runAsUser.",
                        category="security",
                    )
                )
            else:
                reason = (
                    "Container sets runAsUser=0 (root)."
                    if explicit_root
                    else "Container does not set runAsNonRoot=true or a non-zero runAsUser."
                )
                results.append(
                    Result(
                        check_id="SEC-003",
                        severity="HIGH",
                        resource=resource_id,
                        status="FAIL",
                        detail=reason,
                        category="security",
                    )
                )
    return results


def check_allow_privilege_escalation(pods: list[dict[str, Any]]) -> list[Result]:
    """SEC-004: Flag containers that do not explicitly set allowPrivilegeEscalation=false."""
    results: list[Result] = []
    for pod in pods:
        for resource_id, container, _ in _iter_pod_containers(pod):
            sec_ctx = _as_dict(container.get("securityContext"))
            if sec_ctx.get("allowPrivilegeEscalation") is False:
                results.append(
                    Result(
                        check_id="SEC-004",
                        severity="HIGH",
                        resource=resource_id,
                        status="PASS",
                        detail="Container sets allowPrivilegeEscalation=false.",
                        category="security",
                    )
                )
            else:
                results.append(
                    Result(
                        check_id="SEC-004",
                        severity="HIGH",
                        resource=resource_id,
                        status="FAIL",
                        detail="Container does not set allowPrivilegeEscalation=false.",
                        category="security",
                    )
                )
    return results


def check_resource_limits(pods: list[dict[str, Any]]) -> list[Result]:
    """SEC-005: Flag containers without resources.limits (WARN if only CPU or memory is set)."""
    results: list[Result] = []
    for pod in pods:
        for resource_id, container, _ in _iter_pod_containers(pod):
            resources = _as_dict(container.get("resources"))
            limits = _as_dict(resources.get("limits"))
            has_cpu = bool(limits.get("cpu"))
            has_mem = bool(limits.get("memory"))

            if not limits:
                results.append(
                    Result(
                        check_id="SEC-005",
                        severity="MEDIUM",
                        resource=resource_id,
                        status="FAIL",
                        detail="Container defines no resources.limits.",
                        category="security",
                    )
                )
            elif has_cpu and has_mem:
                results.append(
                    Result(
                        check_id="SEC-005",
                        severity="MEDIUM",
                        resource=resource_id,
                        status="PASS",
                        detail="Container defines CPU and memory resources.limits.",
                        category="security",
                    )
                )
            else:
                missing = [
                    name for name, present in (("cpu", has_cpu), ("memory", has_mem)) if not present
                ]
                results.append(
                    Result(
                        check_id="SEC-005",
                        severity="MEDIUM",
                        resource=resource_id,
                        status="WARN",
                        detail=f"Container resources.limits is missing {', '.join(missing)}.",
                        category="security",
                    )
                )
    return results


def check_default_service_account(pods: list[dict[str, Any]]) -> list[Result]:
    """SEC-006: Flag pods using the default ServiceAccount without token automount disabled."""
    results: list[Result] = []
    for pod in pods:
        namespace, pod_name, spec = _pod_meta(pod)
        resource_id = format_resource_id(namespace, pod_name)
        sa_name = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
        automount = spec.get("automountServiceAccountToken")

        if sa_name == "default" and automount is not False:
            results.append(
                Result(
                    check_id="SEC-006",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="FAIL",
                    detail=(
                        "Pod uses the default ServiceAccount without "
                        "automountServiceAccountToken=false."
                    ),
                    category="security",
                )
            )
        else:
            safe_sa = sanitize_name(sa_name, fallback="default")
            detail = (
                "Pod uses default ServiceAccount with automountServiceAccountToken=false."
                if sa_name == "default"
                else f"Pod uses dedicated ServiceAccount '{safe_sa}'."
            )
            results.append(
                Result(
                    check_id="SEC-006",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="PASS",
                    detail=detail,
                    category="security",
                )
            )
    return results


def check_namespace_pod_security(namespaces: list[dict[str, Any]]) -> list[Result]:
    """SEC-007: Flag namespaces missing pod-security.kubernetes.io/enforce labels."""
    results: list[Result] = []
    for ns in namespaces:
        meta = _as_dict(ns.get("metadata"))
        ns_name = sanitize_name(meta.get("name"), fallback="unknown-namespace")
        resource_id = format_resource_id("namespace", ns_name)
        labels = _as_dict(meta.get("labels"))
        enforce_raw = labels.get(_ENFORCE_LABEL)

        if not isinstance(enforce_raw, str) or not enforce_raw.strip():
            results.append(
                Result(
                    check_id="SEC-007",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="FAIL",
                    detail=f"Namespace is missing the {_ENFORCE_LABEL} label.",
                    category="security",
                )
            )
            continue

        enforce = sanitize_name(enforce_raw.strip().lower(), fallback="invalid")
        if enforce in _VALID_SAFE_PSA_LEVELS:
            results.append(
                Result(
                    check_id="SEC-007",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="PASS",
                    detail=f"Namespace enforces Pod Security standard '{enforce}'.",
                    category="security",
                )
            )
        elif enforce == "privileged":
            results.append(
                Result(
                    check_id="SEC-007",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="WARN",
                    detail=f"Namespace sets {_ENFORCE_LABEL}=privileged (unrestricted).",
                    category="security",
                )
            )
        else:
            results.append(
                Result(
                    check_id="SEC-007",
                    severity="MEDIUM",
                    resource=resource_id,
                    status="WARN",
                    detail=f"Namespace has unrecognized {_ENFORCE_LABEL} value '{enforce}'.",
                    category="security",
                )
            )
    return results


def _is_system_subject(subject: dict[str, Any]) -> bool:
    kind = subject.get("kind")
    name = subject.get("name")
    namespace = subject.get("namespace")

    if kind == "ServiceAccount":
        return isinstance(namespace, str) and namespace in _SYSTEM_NAMESPACES
    if kind in {"User", "Group"}:
        return isinstance(name, str) and name.startswith("system:")
    return False


def _format_subject(subject: dict[str, Any]) -> str:
    kind = sanitize_name(subject.get("kind"), fallback="Subject")
    name = sanitize_name(subject.get("name"), fallback="unknown")
    namespace = subject.get("namespace")
    if kind == "ServiceAccount" and isinstance(namespace, str) and namespace:
        ns = sanitize_name(namespace, fallback="default")
        return f"{kind}:{ns}/{name}"
    return f"{kind}:{name}"


def check_cluster_admin_bindings(
    cluster_role_bindings: list[dict[str, Any]],
) -> list[Result]:
    """SEC-008: Flag ClusterRoleBindings granting cluster-admin or system:masters."""
    results: list[Result] = []
    for binding in cluster_role_bindings:
        meta = _as_dict(binding.get("metadata"))
        raw_name = meta.get("name")
        binding_name = sanitize_name(raw_name, fallback="unknown-binding")
        resource_id = format_resource_id("clusterrolebinding", binding_name)

        role_ref = _as_dict(binding.get("roleRef"))
        role_name = role_ref.get("name") if isinstance(role_ref.get("name"), str) else ""
        subjects = [s for s in _as_list(binding.get("subjects")) if isinstance(s, dict)]

        non_system = [s for s in subjects if not _is_system_subject(s)]
        is_privileged_role = role_name in {"cluster-admin", "system:masters"}
        is_builtin_system_binding = isinstance(raw_name, str) and (
            raw_name == "cluster-admin" or raw_name.startswith("system:")
        )
        grants_system_masters_group = any(
            s.get("kind") == "Group" and s.get("name") == "system:masters" for s in subjects
        )

        if is_privileged_role and non_system:
            subject_list = ", ".join(_format_subject(s) for s in non_system)
            safe_role = sanitize_name(role_name, fallback="cluster-admin")
            results.append(
                Result(
                    check_id="SEC-008",
                    severity="CRITICAL",
                    resource=resource_id,
                    status="FAIL",
                    detail=(
                        f"ClusterRoleBinding grants '{safe_role}' to non-system "
                        f"subject(s): {subject_list}."
                    ),
                    category="security",
                )
            )
        elif grants_system_masters_group and not is_builtin_system_binding:
            results.append(
                Result(
                    check_id="SEC-008",
                    severity="CRITICAL",
                    resource=resource_id,
                    status="FAIL",
                    detail=(
                        "Non-system ClusterRoleBinding references superuser group 'system:masters'."
                    ),
                    category="security",
                )
            )
        else:
            results.append(
                Result(
                    check_id="SEC-008",
                    severity="CRITICAL",
                    resource=resource_id,
                    status="PASS",
                    detail=(
                        "ClusterRoleBinding does not grant cluster-admin or "
                        "system:masters to non-system subjects."
                    ),
                    category="security",
                )
            )
    return results


@dataclass(frozen=True)
class _CniPolicyReadiness:
    status: Literal["enabled", "disabled", "unknown"]
    note: str = ""


def build_network_policy_remediation(
    namespace: str = "<namespace>",
    *,
    include_ipv6: bool = False,
    vpc_cni_disabled: bool = False,
) -> str:
    """Build an actionable NetworkPolicy YAML snippet for default-deny + IMDS blocking."""
    ns_label = (
        "<namespace>"
        if namespace == "<namespace>"
        else sanitize_name(namespace, fallback="default")
    )
    lines: list[str] = []
    if vpc_cni_disabled:
        lines.append(
            "# Prerequisite: enable VPC CNI network policy enforcement on the EKS vpc-cni add-on"
        )
        lines.append('# configurationValues: {"enableNetworkPolicy": "true"}')
    lines.extend(
        [
            "apiVersion: networking.k8s.io/v1",
            "kind: NetworkPolicy",
            "metadata:",
            "  name: default-deny-all",
            f"  namespace: {ns_label}",
            "spec:",
            "  podSelector: {}",
            "  policyTypes:",
            "    - Ingress",
            "    - Egress",
            "---",
            "apiVersion: networking.k8s.io/v1",
            "kind: NetworkPolicy",
            "metadata:",
            "  name: allow-egress-except-imds",
            f"  namespace: {ns_label}",
            "spec:",
            "  podSelector: {}",
            "  policyTypes:",
            "    - Egress",
            "  egress:",
            "    - to:",
            "        - ipBlock:",
            "            cidr: 0.0.0.0/0",
            "            except:",
            "              - 169.254.169.254/32",
        ]
    )
    if include_ipv6:
        lines.extend(
            [
                "        - ipBlock:",
                "            cidr: ::/0",
                "            except:",
                "              - fd00:ec2::254/128",
            ]
        )
    lines.extend(
        [
            "    - to:",
            "        - namespaceSelector:",
            "            matchLabels:",
            "              kubernetes.io/metadata.name: kube-system",
            "          podSelector:",
            "            matchLabels:",
            "              k8s-app: kube-dns",
            "      ports:",
            "        - protocol: UDP",
            "          port: 53",
            "        - protocol: TCP",
            "          port: 53",
        ]
    )
    return "\n".join(lines)


CHECK_REMEDIATIONS: dict[str, str] = {
    "SEC-066": build_network_policy_remediation("<namespace>"),
}


def _parse_bool_flag(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
    return None


def _extract_cni_from_config_dict(
    cfg: dict[str, Any],
) -> tuple[bool | None, str | None]:
    enabled: bool | None = None
    for key in ("vpc_cni_network_policy_enabled", "enableNetworkPolicy", "network_policy_enforced"):
        if key in cfg:
            enabled = _parse_bool_flag(cfg.get(key))
            if enabled is not None:
                break
    mode_raw = (
        cfg.get("networkPolicyEnforcingMode")
        or cfg.get("network_policy_enforcing_mode")
        or cfg.get("enforcingMode")
    )
    mode = (
        sanitize_name(mode_raw.strip().lower(), fallback="")
        if isinstance(mode_raw, str) and mode_raw.strip()
        else None
    )
    return enabled, mode or None


def _detect_cni_from_metadata(
    cluster_metadata: dict[str, Any] | None,
) -> _CniPolicyReadiness | None:
    if not isinstance(cluster_metadata, dict):
        return None

    candidates: list[dict[str, Any]] = [cluster_metadata]
    for nested_key in ("vpc_cni", "cni"):
        nested = cluster_metadata.get(nested_key)
        if isinstance(nested, dict):
            candidates.append(nested)

    addons: list[Any] = []
    if isinstance(cluster_metadata.get("addon"), dict):
        addons.append(cluster_metadata["addon"])
    addons.extend(_as_list(cluster_metadata.get("addons")))
    for addon in addons:
        if not isinstance(addon, dict) or addon.get("addonName") != "vpc-cni":
            continue
        raw_cfg = addon.get("configurationValues")
        if isinstance(raw_cfg, dict):
            candidates.append(raw_cfg)
        elif isinstance(raw_cfg, str) and raw_cfg.strip():
            try:
                parsed = json.loads(raw_cfg)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                candidates.append(parsed)

    for cfg in candidates:
        enabled, mode = _extract_cni_from_config_dict(cfg)
        if enabled is True:
            mode_note = f" ({mode} mode)" if mode else ""
            return _CniPolicyReadiness(
                "enabled",
                f"VPC CNI network policy enforcement enabled{mode_note}",
            )
        if enabled is False:
            return _CniPolicyReadiness(
                "disabled",
                "VPC CNI network policy enforcement disabled in cluster metadata",
            )
    return None


def _inspect_aws_node_pod(pod: dict[str, Any]) -> tuple[bool, str | None]:
    spec = _as_dict(pod.get("spec"))
    has_policy_agent = False
    env_flag: bool | None = None
    arg_flag: bool | None = None
    mode: str | None = None

    for ctr in _as_list(spec.get("containers")):
        if not isinstance(ctr, dict):
            continue
        name = ctr.get("name") if isinstance(ctr.get("name"), str) else ""
        image = ctr.get("image") if isinstance(ctr.get("image"), str) else ""
        if name == "aws-network-policy-agent" or "network-policy-agent" in image:
            has_policy_agent = True

        for env_entry in _as_list(ctr.get("env")):
            if not isinstance(env_entry, dict):
                continue
            env_name = env_entry.get("name")
            env_val = env_entry.get("value")
            if env_name == "ENABLE_NETWORK_POLICY":
                parsed = _parse_bool_flag(env_val)
                if parsed is not None:
                    env_flag = parsed
            elif env_name == "NETWORK_POLICY_ENFORCING_MODE" and isinstance(env_val, str):
                cleaned = sanitize_name(env_val.strip().lower(), fallback="")
                if cleaned:
                    mode = cleaned

        tokens = [
            tok
            for tok in [*_as_list(ctr.get("command")), *_as_list(ctr.get("args"))]
            if isinstance(tok, str)
        ]
        for idx, tok in enumerate(tokens):
            if tok.startswith("--enable-network-policy="):
                parsed = _parse_bool_flag(tok.split("=", 1)[1])
                if parsed is not None:
                    arg_flag = parsed
            elif tok == "--enable-network-policy" and idx + 1 < len(tokens):
                parsed = _parse_bool_flag(tokens[idx + 1])
                if parsed is not None:
                    arg_flag = parsed
            elif tok.startswith("--network-policy-enforcing-mode="):
                cleaned = sanitize_name(tok.split("=", 1)[1].strip().lower(), fallback="")
                if cleaned:
                    mode = cleaned

    if env_flag is False or arg_flag is False:
        return False, mode
    if has_policy_agent or env_flag is True or arg_flag is True:
        return True, mode
    return False, mode


def _detect_cni_policy_readiness(
    pods: list[dict[str, Any]],
    cluster_metadata: dict[str, Any] | None = None,
) -> _CniPolicyReadiness:
    from_metadata = _detect_cni_from_metadata(cluster_metadata)
    if from_metadata is not None:
        return from_metadata

    aws_node_states: list[tuple[bool, str | None]] = []
    for pod in pods:
        status = _as_dict(pod.get("status"))
        if status.get("phase") in _TERMINAL_POD_PHASES:
            continue
        meta = _as_dict(pod.get("metadata"))
        raw_ns = meta.get("namespace") if isinstance(meta.get("namespace"), str) else "default"
        if raw_ns not in _CNI_NAMESPACES:
            continue
        raw_name = meta.get("name") if isinstance(meta.get("name"), str) else ""
        labels = _as_dict(meta.get("labels"))
        k8s_app = labels.get("k8s-app") if isinstance(labels.get("k8s-app"), str) else ""
        app_name = (
            labels.get("app.kubernetes.io/name")
            if isinstance(labels.get("app.kubernetes.io/name"), str)
            else ""
        )

        if (
            k8s_app == "calico-node"
            or app_name == "calico-node"
            or raw_name.startswith("calico-node")
        ):
            return _CniPolicyReadiness("enabled", "Calico network policy enforcement detected")
        if (
            k8s_app == "cilium"
            or app_name in {"cilium", "cilium-agent"}
            or raw_name.startswith("cilium-")
        ):
            return _CniPolicyReadiness("enabled", "Cilium network policy enforcement detected")

        if raw_ns == "kube-system" and (
            k8s_app == "aws-node"
            or app_name == "aws-node"
            or raw_name == "aws-node"
            or raw_name.startswith("aws-node-")
        ):
            aws_node_states.append(_inspect_aws_node_pod(pod))

    if not aws_node_states:
        return _CniPolicyReadiness("unknown", "")

    enabled_count = sum(1 for enabled, _ in aws_node_states if enabled)
    modes = sorted({mode for _, mode in aws_node_states if mode})
    if enabled_count == len(aws_node_states):
        mode_note = f" ({'/'.join(modes)} mode)" if modes else ""
        return _CniPolicyReadiness(
            "enabled",
            f"VPC CNI network policy enforcement enabled{mode_note}",
        )
    if enabled_count > 0:
        return _CniPolicyReadiness(
            "disabled",
            f"VPC CNI network policy enforcement enabled on only "
            f"{enabled_count}/{len(aws_node_states)} aws-node pod(s)",
        )
    return _CniPolicyReadiness(
        "disabled",
        "VPC CNI (aws-node) detected without aws-network-policy-agent "
        "or ENABLE_NETWORK_POLICY=true",
    )


def _effective_policy_types(spec: dict[str, Any]) -> frozenset[str]:
    raw_types = spec.get("policyTypes")
    if isinstance(raw_types, list) and raw_types:
        parsed = {t for t in raw_types if isinstance(t, str) and t in {"Ingress", "Egress"}}
        if parsed:
            return frozenset(parsed)
    types = {"Ingress"}
    if "egress" in spec and spec["egress"] is not None:
        types.add("Egress")
    return frozenset(types)


def _selects_all_pods(spec: dict[str, Any]) -> bool:
    selector = spec.get("podSelector")
    if selector is None:
        return True
    if not isinstance(selector, dict):
        return False
    match_labels = selector.get("matchLabels")
    match_expressions = selector.get("matchExpressions")
    has_labels = isinstance(match_labels, dict) and len(match_labels) > 0
    has_exprs = isinstance(match_expressions, list) and len(match_expressions) > 0
    return not has_labels and not has_exprs


def _is_allow_all_ingress_rule(rule: Any) -> bool:
    if not isinstance(rule, dict):
        return False
    from_peers = _as_list(rule.get("from"))
    ports = _as_list(rule.get("ports"))
    return not from_peers and not ports


def _ports_allow_imds(ports_raw: Any) -> bool:
    ports = _as_list(ports_raw)
    if not ports:
        return True
    for entry in ports:
        if not isinstance(entry, dict):
            continue
        proto_raw = entry.get("protocol")
        protocol = (
            proto_raw.strip().upper() if isinstance(proto_raw, str) and proto_raw.strip() else "TCP"
        )
        if protocol != "TCP":
            continue
        port = entry.get("port")
        if port is None:
            return True
        if isinstance(port, int) and not isinstance(port, bool):
            end_port = entry.get("endPort")
            if isinstance(end_port, int) and not isinstance(end_port, bool) and end_port >= port:
                if port <= _IMDS_PORT <= end_port:
                    return True
            elif port == _IMDS_PORT:
                return True
        elif isinstance(port, str) and port.strip() == str(_IMDS_PORT):
            return True
    return False


def _parse_network(cidr: Any) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    if not isinstance(cidr, str) or not cidr.strip():
        return None
    try:
        return ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return None


def _ip_block_imds_exposure(ip_block: dict[str, Any]) -> Literal["none", "ipv4", "ipv6"]:
    cidr_net = _parse_network(ip_block.get("cidr"))
    if cidr_net is None:
        return "none"
    except_nets = [
        net for raw in _as_list(ip_block.get("except")) if (net := _parse_network(raw)) is not None
    ]
    if (
        cidr_net.version == 4
        and _IMDS_IPV4 in cidr_net
        and not any(net.version == 4 and _IMDS_IPV4 in net for net in except_nets)
    ):
        return "ipv4"
    if (
        cidr_net.version == 6
        and _IMDS_IPV6 in cidr_net
        and not any(net.version == 6 and _IMDS_IPV6 in net for net in except_nets)
    ):
        return "ipv6"
    return "none"


def _analyze_egress_policy_imds(
    policy: dict[str, Any],
) -> tuple[Literal["none", "warn", "fail"], bool]:
    spec = _as_dict(policy.get("spec"))
    if "Egress" not in _effective_policy_types(spec):
        return "none", False

    level: Literal["none", "warn", "fail"] = "none"
    has_ipv6 = False
    for rule in _as_list(spec.get("egress")):
        if not isinstance(rule, dict):
            continue
        allows_imds_port = _ports_allow_imds(rule.get("ports"))
        to_peers = _as_list(rule.get("to"))
        if not to_peers:
            if allows_imds_port:
                level = "fail"
            continue

        for peer in to_peers:
            if not isinstance(peer, dict):
                continue
            ip_block = _as_dict(peer.get("ipBlock"))
            if not ip_block:
                continue
            exposure = _ip_block_imds_exposure(ip_block)
            if exposure == "none":
                continue
            if exposure == "ipv6":
                has_ipv6 = True
            if allows_imds_port:
                level = "fail"
            elif level == "none":
                level = "warn"

    return level, has_ipv6


def check_network_policy_imds(
    namespaces: list[dict[str, Any]],
    pods: list[dict[str, Any]],
    network_policies: list[dict[str, Any]] | None,
    *,
    cluster_metadata: dict[str, Any] | None = None,
    system_namespaces: Collection[str] | None = None,
    target_namespaces: Collection[str] | None = None,
) -> list[Result]:
    """SEC-066: Audit namespace NetworkPolicy coverage and AWS IMDS egress protection."""
    if network_policies is None:
        return []

    excluded = _SYSTEM_NAMESPACES if system_namespaces is None else frozenset(system_namespaces)
    targets = frozenset(target_namespaces) if target_namespaces is not None else None

    ordered_namespaces: list[str] = []
    seen_namespaces: set[str] = set()
    for ns in namespaces:
        meta = _as_dict(ns.get("metadata"))
        raw_name = meta.get("name")
        if isinstance(raw_name, str) and raw_name.strip() and raw_name not in seen_namespaces:
            seen_namespaces.add(raw_name)
            ordered_namespaces.append(raw_name)

    active_pod_counts: dict[str, int] = {}
    for pod in pods:
        status = _as_dict(pod.get("status"))
        if status.get("phase") in _TERMINAL_POD_PHASES:
            continue
        meta = _as_dict(pod.get("metadata"))
        raw_ns = meta.get("namespace")
        ns_key = raw_ns if isinstance(raw_ns, str) and raw_ns.strip() else "default"
        active_pod_counts[ns_key] = active_pod_counts.get(ns_key, 0) + 1
        if ns_key not in seen_namespaces:
            seen_namespaces.add(ns_key)
            ordered_namespaces.append(ns_key)

    policies_by_ns: dict[str, list[dict[str, Any]]] = {}
    for policy in network_policies:
        if not isinstance(policy, dict):
            continue
        meta = _as_dict(policy.get("metadata"))
        raw_ns = meta.get("namespace")
        ns_key = raw_ns if isinstance(raw_ns, str) and raw_ns.strip() else "default"
        policies_by_ns.setdefault(ns_key, []).append(policy)

    cni = _detect_cni_policy_readiness(pods, cluster_metadata)
    cni_disabled = cni.status == "disabled"
    cni_suffix = f" {cni.note}." if cni.note else ""

    results: list[Result] = []
    for raw_ns in ordered_namespaces:
        if targets is not None:
            if raw_ns not in targets:
                continue
        elif raw_ns in excluded:
            continue

        active_pods = active_pod_counts.get(raw_ns, 0)
        if active_pods == 0:
            continue

        safe_ns = sanitize_name(raw_ns, fallback="unknown-namespace")
        resource_id = format_resource_id("namespace", safe_ns)
        ns_policies = policies_by_ns.get(raw_ns, [])

        def _make_result(
            status: Status,
            detail: str,
            *,
            ns: str = safe_ns,
            res_id: str = resource_id,
            include_remediation: bool = True,
            ipv6: bool = False,
        ) -> Result:
            remediation = (
                build_network_policy_remediation(
                    ns,
                    include_ipv6=ipv6,
                    vpc_cni_disabled=cni_disabled,
                )
                if include_remediation
                else None
            )
            return Result(
                check_id="SEC-066",
                severity="HIGH",
                resource=res_id,
                status=status,
                detail=detail,
                category="security",
                remediation=remediation,
            )

        if not ns_policies:
            results.append(
                _make_result(
                    "FAIL",
                    f"Namespace has {active_pods} active workload(s) and no NetworkPolicy "
                    "(missing default-deny Ingress/Egress and AWS IMDS 169.254.169.254/32 "
                    f"egress protection).{cni_suffix}",
                )
            )
            continue

        isolates_all_ingress = False
        allows_all_ingress = False
        isolates_all_egress = False
        imds_fail_policies: list[str] = []
        imds_warn_policies: list[str] = []
        imds_has_ipv6 = False

        for idx, policy in enumerate(ns_policies):
            meta = _as_dict(policy.get("metadata"))
            pol_name = sanitize_name(meta.get("name"), fallback=f"policy-{idx}")
            spec = _as_dict(policy.get("spec"))
            p_types = _effective_policy_types(spec)
            all_pods = _selects_all_pods(spec)

            if all_pods and "Ingress" in p_types:
                isolates_all_ingress = True
                if any(_is_allow_all_ingress_rule(r) for r in _as_list(spec.get("ingress"))):
                    allows_all_ingress = True

            if all_pods and "Egress" in p_types:
                isolates_all_egress = True

            exposure, is_ipv6 = _analyze_egress_policy_imds(policy)
            if exposure == "fail":
                imds_fail_policies.append(pol_name)
                imds_has_ipv6 = imds_has_ipv6 or is_ipv6
            elif exposure == "warn":
                imds_warn_policies.append(pol_name)
                imds_has_ipv6 = imds_has_ipv6 or is_ipv6

        has_default_deny_ingress = isolates_all_ingress and not allows_all_ingress
        has_default_deny_egress = isolates_all_egress
        imds_target = (
            "169.254.169.254/32 / fd00:ec2::254/128" if imds_has_ipv6 else "169.254.169.254/32"
        )

        if not has_default_deny_egress:
            detail = (
                "Namespace defines default-deny Ingress but lacks a default-deny Egress "
                "NetworkPolicy (podSelector: {}), leaving AWS IMDS (169.254.169.254/32) "
                f"egress unrestricted.{cni_suffix}"
                if has_default_deny_ingress
                else f"Namespace has {active_pods} active workload(s) without a namespace-wide "
                "(podSelector: {}) default-deny Ingress/Egress NetworkPolicy, leaving AWS "
                f"IMDS (169.254.169.254/32) egress unrestricted.{cni_suffix}"
            )
            results.append(_make_result("FAIL", detail, ipv6=imds_has_ipv6))
            continue

        if imds_fail_policies:
            pol_list = ", ".join(imds_fail_policies)
            ingress_gap = "" if has_default_deny_ingress else " Also missing default-deny Ingress."
            results.append(
                _make_result(
                    "FAIL",
                    f"Namespace egress NetworkPolicy ({pol_list}) permits unrestricted access to "
                    f"AWS IMDS ({imds_target}) without an explicit except block.{ingress_gap}"
                    f"{cni_suffix}",
                    ipv6=imds_has_ipv6,
                )
            )
            continue

        if not has_default_deny_ingress:
            warn_note = (
                f" Egress policy ({', '.join(imds_warn_policies)}) also includes IMDS CIDR "
                "without except on non-HTTP ports."
                if imds_warn_policies
                else ""
            )
            results.append(
                _make_result(
                    "WARN",
                    "Namespace enforces default-deny Egress with AWS IMDS (169.254.169.254/32) "
                    "excluded, but is missing a default-deny Ingress NetworkPolicy "
                    f"(podSelector: {{}}).{warn_note}{cni_suffix}",
                    ipv6=imds_has_ipv6,
                )
            )
            continue

        if imds_warn_policies:
            pol_list = ", ".join(imds_warn_policies)
            results.append(
                _make_result(
                    "WARN",
                    f"Namespace egress NetworkPolicy ({pol_list}) includes AWS IMDS "
                    f"({imds_target}) in ipBlock without an explicit except block "
                    f"(currently restricted to non-HTTP ports).{cni_suffix}",
                    ipv6=imds_has_ipv6,
                )
            )
            continue

        if cni_disabled:
            results.append(
                _make_result(
                    "WARN",
                    "Namespace enforces default-deny Ingress/Egress and excludes AWS IMDS "
                    f"(169.254.169.254/32), but {cni.note}; policies will not be enforced.",
                )
            )
            continue

        results.append(
            _make_result(
                "PASS",
                "Namespace enforces default-deny Ingress and Egress NetworkPolicies with "
                f"AWS IMDS (169.254.169.254/32) excluded.{cni_suffix}",
                include_remediation=False,
            )
        )

    return results


def run_security_checks(
    snapshot: ClusterSnapshot,
    *,
    system_namespaces: Collection[str] | None = None,
    target_namespaces: Collection[str] | None = None,
) -> list[Result]:
    """Execute all Kubernetes security posture checks against a ClusterSnapshot."""
    results: list[Result] = []
    results.extend(check_privileged_containers(snapshot.pods))
    results.extend(check_host_namespaces(snapshot.pods))
    results.extend(check_run_as_non_root(snapshot.pods))
    results.extend(check_allow_privilege_escalation(snapshot.pods))
    results.extend(check_resource_limits(snapshot.pods))
    results.extend(check_default_service_account(snapshot.pods))
    results.extend(check_namespace_pod_security(snapshot.namespaces))
    results.extend(check_cluster_admin_bindings(snapshot.cluster_role_bindings))
    results.extend(
        check_network_policy_imds(
            snapshot.namespaces,
            snapshot.pods,
            snapshot.network_policies,
            cluster_metadata=snapshot.cluster_metadata,
            system_namespaces=system_namespaces,
            target_namespaces=target_namespaces,
        )
    )
    return results
