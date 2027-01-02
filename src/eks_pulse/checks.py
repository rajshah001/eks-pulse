"""Pure Kubernetes and EKS security posture checks and name-sanitizing helpers."""

from __future__ import annotations

import re
from collections.abc import Iterator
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
_ENFORCE_LABEL = "pod-security.kubernetes.io/enforce"
_VALID_SAFE_PSA_LEVELS = frozenset({"baseline", "restricted"})
_PSA_PRIVILEGED_EXEMPTION_ANNOTATION = "eks-pulse.io/psa-privileged-exemption"
_NON_EXEMPTION_VALUES = frozenset({"false", "0", "no", "none"})
_REQUIRED_CONTROL_PLANE_LOGS: tuple[str, ...] = ("api", "audit", "authenticator")
_KMS_KEY_ARN_RE = re.compile(
    r"^arn:aws(?:-[a-z0-9-]+)?:kms:[a-z0-9-]+:\d{12}:(?:key|alias)/[A-Za-z0-9/_-]+$"
)


@dataclass(frozen=True)
class Result:
    """Single check evaluation outcome for a Kubernetes or FinOps resource."""

    check_id: str
    severity: Severity
    resource: str
    status: Status
    detail: str
    category: Category = "security"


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
    "SEC-065": (
        "security",
        "HIGH",
        "Namespace lacks Pod Security Admission enforcement or EKS cluster lacks "
        "control-plane logging or secrets envelope encryption",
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


def _get_privileged_exemption_reason(annotations: dict[str, Any]) -> str | None:
    """Return a sanitized rationale when a valid privileged PSA exemption annotation is set."""
    raw = annotations.get(_PSA_PRIVILEGED_EXEMPTION_ANNOTATION)
    if not isinstance(raw, str):
        return None
    reason = sanitize_text(raw, max_len=120)
    if not reason or reason.lower() in _NON_EXEMPTION_VALUES:
        return None
    return reason


def _evaluate_namespace_psa(ns: dict[str, Any]) -> Result | None:
    """Evaluate SEC-065 Pod Security Admission enforcement for one namespace."""
    meta = _as_dict(_as_dict(ns).get("metadata"))
    raw_name = meta.get("name")
    if isinstance(raw_name, str) and raw_name in _SYSTEM_NAMESPACES:
        return None

    ns_name = sanitize_name(raw_name, fallback="unknown-namespace")
    resource_id = format_resource_id("namespace", ns_name)
    labels = _as_dict(meta.get("labels"))
    annotations = _as_dict(meta.get("annotations"))
    enforce_raw = labels.get(_ENFORCE_LABEL)

    if not isinstance(enforce_raw, str) or not enforce_raw.strip():
        return Result(
            check_id="SEC-065",
            severity="HIGH",
            resource=resource_id,
            status="FAIL",
            detail=(
                f"Namespace is missing the {_ENFORCE_LABEL} label. "
                f"Remediation: kubectl label ns {ns_name} {_ENFORCE_LABEL}=restricted "
                "pod-security.kubernetes.io/audit=restricted "
                "pod-security.kubernetes.io/warn=restricted --overwrite"
            ),
            category="security",
        )

    if enforce_raw == "restricted":
        return Result(
            check_id="SEC-065",
            severity="HIGH",
            resource=resource_id,
            status="PASS",
            detail=(
                "Namespace enforces Pod Security standard 'restricted' "
                f"({_ENFORCE_LABEL}=restricted)."
            ),
            category="security",
        )

    if enforce_raw == "baseline":
        return Result(
            check_id="SEC-065",
            severity="HIGH",
            resource=resource_id,
            status="PASS",
            detail=(
                f"Namespace enforces Pod Security standard 'baseline' ({_ENFORCE_LABEL}=baseline; "
                "'restricted' recommended where compatible)."
            ),
            category="security",
        )

    if enforce_raw == "privileged":
        exemption_reason = _get_privileged_exemption_reason(annotations)
        if exemption_reason is not None:
            return Result(
                check_id="SEC-065",
                severity="HIGH",
                resource=resource_id,
                status="PASS",
                detail=(
                    f"Namespace sets {_ENFORCE_LABEL}=privileged with explicit exemption "
                    f"({_PSA_PRIVILEGED_EXEMPTION_ANNOTATION}: '{exemption_reason}')."
                ),
                category="security",
            )
        return Result(
            check_id="SEC-065",
            severity="HIGH",
            resource=resource_id,
            status="FAIL",
            detail=(
                f"Namespace sets {_ENFORCE_LABEL}=privileged without an explicit "
                f"{_PSA_PRIVILEGED_EXEMPTION_ANNOTATION} annotation. "
                f"Remediation: kubectl label ns {ns_name} {_ENFORCE_LABEL}=restricted "
                f"--overwrite (or annotate {_PSA_PRIVILEGED_EXEMPTION_ANNOTATION} "
                "with a justification)"
            ),
            category="security",
        )

    safe_enforce = sanitize_name(enforce_raw, fallback="invalid")
    return Result(
        check_id="SEC-065",
        severity="HIGH",
        resource=resource_id,
        status="FAIL",
        detail=(
            f"Namespace sets invalid {_ENFORCE_LABEL}='{safe_enforce}' "
            "(expected 'restricted' or 'baseline'). "
            f"Remediation: kubectl label ns {ns_name} {_ENFORCE_LABEL}=restricted --overwrite"
        ),
        category="security",
    )


def _extract_enabled_control_plane_logs(cluster: dict[str, Any]) -> set[str] | None:
    """Return enabled EKS control-plane log types, or None when logging config is absent."""
    logging_cfg = cluster.get("logging")
    if not isinstance(logging_cfg, dict):
        return None
    setups = logging_cfg.get("clusterLogging")
    if not isinstance(setups, list):
        return None

    enabled: set[str] = set()
    disabled: set[str] = set()
    for raw_setup in setups:
        if not isinstance(raw_setup, dict):
            continue
        types = [t for t in _as_list(raw_setup.get("types")) if isinstance(t, str)]
        if raw_setup.get("enabled") is True:
            enabled.update(types)
        elif raw_setup.get("enabled") is False:
            disabled.update(types)
    return enabled - disabled


def _evaluate_cluster_logging(cluster: dict[str, Any], cluster_name: str) -> Result:
    """Evaluate SEC-065 EKS control-plane audit/API/authenticator logging posture."""
    resource_id = format_resource_id("cluster", cluster_name, "control-plane-logging")
    enabled = _extract_enabled_control_plane_logs(cluster)
    remediation = (
        f"Remediation: aws eks update-cluster-config --name {cluster_name} "
        '--logging \'{"clusterLogging":[{"types":["api","audit","authenticator"],'
        '"enabled":true}]}\' '
        '(Terraform: enabled_cluster_log_types = ["api", "audit", "authenticator"]).'
    )

    if enabled is None:
        return Result(
            check_id="SEC-065",
            severity="HIGH",
            resource=resource_id,
            status="FAIL",
            detail=(
                "EKS control-plane logging configuration is missing "
                f"(required: api, audit, authenticator). {remediation}"
            ),
            category="security",
        )

    missing = [lt for lt in _REQUIRED_CONTROL_PLANE_LOGS if lt not in enabled]
    if not missing:
        return Result(
            check_id="SEC-065",
            severity="HIGH",
            resource=resource_id,
            status="PASS",
            detail=(
                "EKS control-plane logging enables required log types: api, audit, authenticator."
            ),
            category="security",
        )

    missing_str = ", ".join(missing)
    if "audit" in missing:
        return Result(
            check_id="SEC-065",
            severity="HIGH",
            resource=resource_id,
            status="FAIL",
            detail=(
                f"EKS control-plane logging disables required log type(s): {missing_str}. "
                f"{remediation}"
            ),
            category="security",
        )

    return Result(
        check_id="SEC-065",
        severity="HIGH",
        resource=resource_id,
        status="WARN",
        detail=(
            f"EKS control-plane logging enables audit but disables: {missing_str}. {remediation}"
        ),
        category="security",
    )


def _evaluate_cluster_secrets_encryption(cluster: dict[str, Any], cluster_name: str) -> Result:
    """Evaluate SEC-065 EKS KMS envelope encryption posture for Kubernetes secrets."""
    resource_id = format_resource_id("cluster", cluster_name, "secrets-encryption")
    remediation = (
        f"Remediation: aws eks associate-encryption-config --cluster-name {cluster_name} "
        '--encryption-config \'[{"resources":["secrets"],'
        '"provider":{"keyArn":"<kms-key-arn>"}}]\' '
        '(Terraform: encryption_config { resources = ["secrets"] '
        "provider { key_arn = ... } })."
    )

    configs = cluster.get("encryptionConfig")
    if not isinstance(configs, list) or not configs:
        return Result(
            check_id="SEC-065",
            severity="HIGH",
            resource=resource_id,
            status="FAIL",
            detail=(
                "EKS cluster does not configure encryptionConfig for Kubernetes secrets. "
                f"{remediation}"
            ),
            category="security",
        )

    has_secrets_entry = False
    for raw_entry in configs:
        if not isinstance(raw_entry, dict):
            continue
        resources = [r for r in _as_list(raw_entry.get("resources")) if isinstance(r, str)]
        if "secrets" not in resources:
            continue
        has_secrets_entry = True
        provider = _as_dict(raw_entry.get("provider"))
        key_arn = provider.get("keyArn")
        if isinstance(key_arn, str) and _KMS_KEY_ARN_RE.fullmatch(key_arn.strip()):
            safe_arn = sanitize_text(key_arn.strip(), max_len=200)
            return Result(
                check_id="SEC-065",
                severity="HIGH",
                resource=resource_id,
                status="PASS",
                detail=(
                    "EKS cluster enables KMS envelope encryption for Kubernetes secrets "
                    f"({safe_arn})."
                ),
                category="security",
            )

    reason = (
        "EKS cluster encryptionConfig for secrets is missing a valid KMS provider.keyArn."
        if has_secrets_entry
        else "EKS cluster encryptionConfig does not include Kubernetes secrets."
    )
    return Result(
        check_id="SEC-065",
        severity="HIGH",
        resource=resource_id,
        status="FAIL",
        detail=f"{reason} {remediation}",
        category="security",
    )


def check_pss_and_control_plane_posture(
    namespaces: list[dict[str, Any]],
    cluster: dict[str, Any] | None = None,
) -> list[Result]:
    """SEC-065: Audit namespace Pod Security Admission and EKS control-plane logging/encryption.

    Audits non-system namespaces (excluding kube-system, kube-public, kube-node-lease) for
    pod-security.kubernetes.io/enforce labels, flagging missing labels or unexempted 'privileged'
    enforcement. When EKS cluster metadata (cluster.json) is supplied, also audits required
    control-plane log types (api, audit, authenticator) and KMS secrets envelope encryption.
    """
    results: list[Result] = []
    for ns in namespaces:
        outcome = _evaluate_namespace_psa(ns)
        if outcome is not None:
            results.append(outcome)

    if cluster is not None:
        cluster_dict = _as_dict(cluster)
        cluster_name = sanitize_name(cluster_dict.get("name"), fallback="unknown-cluster")
        results.append(_evaluate_cluster_logging(cluster_dict, cluster_name))
        results.append(_evaluate_cluster_secrets_encryption(cluster_dict, cluster_name))

    return results


def run_security_checks(snapshot: ClusterSnapshot) -> list[Result]:
    """Execute all Kubernetes and EKS security posture checks against a ClusterSnapshot."""
    results: list[Result] = []
    results.extend(check_privileged_containers(snapshot.pods))
    results.extend(check_host_namespaces(snapshot.pods))
    results.extend(check_run_as_non_root(snapshot.pods))
    results.extend(check_allow_privilege_escalation(snapshot.pods))
    results.extend(check_resource_limits(snapshot.pods))
    results.extend(check_default_service_account(snapshot.pods))
    results.extend(check_namespace_pod_security(snapshot.namespaces))
    results.extend(check_cluster_admin_bindings(snapshot.cluster_role_bindings))
    results.extend(check_pss_and_control_plane_posture(snapshot.namespaces, snapshot.cluster))
    return results
