"""Pure Kubernetes security posture checks and name-sanitizing helpers."""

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
_ADMIN_ACCESS_POLICY = "AdministratorAccess"
_SOURCE_ACCOUNT_CONDITION = "aws:sourceaccount"
_OPTIONAL_IAM_FIELDS = ("assumeRolePolicyDocument", "attachedPolicyArns", "inlinePolicyStatements")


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
    "SEC-010": (
        "security",
        "HIGH",
        "EKS Pod Identity association grants an unscoped trust policy or administrator access",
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


def _text_values(value: Any) -> list[str]:
    """Return the string items of a policy element that is a scalar or a list."""
    values = value if isinstance(value, list) else [value]
    return [item for item in values if isinstance(item, str)]


def _has_wildcard(values: list[str]) -> bool:
    return any("*" in value for value in values)


def _allow_statements(statements: Any) -> list[dict[str, Any]]:
    """Return the Allow statements of a Statement element or list; a missing Effect is Allow."""
    raw = [statements] if isinstance(statements, dict) else _as_list(statements)
    return [
        statement
        for statement in raw
        if isinstance(statement, dict) and str(statement.get("Effect", "Allow")).lower() != "deny"
    ]


def _condition_entries(statement: dict[str, Any]) -> list[tuple[str, str, list[str]]]:
    """Flatten a statement's Condition block into (operator, key, values) tuples."""
    return [
        (operator, key, _text_values(value))
        for operator, pairs in _as_dict(statement.get("Condition")).items()
        for key, value in _as_dict(pairs).items()
    ]


def _principal_values(statement: dict[str, Any]) -> list[str]:
    """Flatten a statement's Principal element into its string values."""
    principal = statement.get("Principal")
    if isinstance(principal, dict):
        return [value for entry in principal.values() for value in _text_values(entry)]
    return _text_values(principal)


def _trust_policy_findings(policy: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Return (fail, warn) findings for the Allow statements of a role trust policy."""
    fails: list[str] = []
    warns: list[str] = []
    for idx, statement in enumerate(_allow_statements(policy.get("Statement")), start=1):
        where = f"Trust policy Allow statement {idx}"
        if _has_wildcard(_principal_values(statement)):
            fails.append(f"{where} has a wildcard Principal.")
        conditions = _condition_entries(statement)
        if not conditions:
            fails.append(f"{where} has no Condition.")
            continue
        if not any(key.lower() == _SOURCE_ACCOUNT_CONDITION for _, key, _ in conditions):
            warns.append(f"{where} has no aws:SourceAccount condition.")
        if any(
            key.lower().endswith(":sub")
            and operator.rsplit(":", 1)[-1].lower() == "stringlike"
            and _has_wildcard(values)
            for operator, key, values in conditions
        ):
            warns.append(f"{where} scopes ':sub' with a StringLike wildcard.")
    return fails, warns


def check_pod_identity_associations(
    associations: list[dict[str, Any]] | None,
) -> list[Result]:
    """SEC-010: Flag Pod Identity associations with an unscoped trust policy or admin access."""
    results: list[Result] = []
    for association in associations or []:
        namespace = sanitize_name(association.get("namespace"), fallback="unknown-namespace")
        service_account = sanitize_name(
            association.get("serviceAccount"), fallback="unknown-service-account"
        )

        fails, warns = _trust_policy_findings(_as_dict(association.get("assumeRolePolicyDocument")))
        attached_names = [
            arn.rsplit("/", 1)[-1] for arn in _text_values(association.get("attachedPolicyArns"))
        ]
        if _ADMIN_ACCESS_POLICY in attached_names:
            fails.append("Attached policy 'AdministratorAccess' grants administrator access.")
        if any(
            "*" in _text_values(statement.get("Action"))
            and "*" in _text_values(statement.get("Resource"))
            for statement in _allow_statements(association.get("inlinePolicyStatements"))
        ):
            fails.append("Inline policy Allow statement grants Action '*' on Resource '*'.")

        if fails:
            status: Status = "FAIL"
            detail = " ".join(fails)
        elif warns:
            status = "WARN"
            detail = " ".join(warns)
        else:
            status = "PASS"
            detail = (
                "No unscoped trust policy or administrator access found."
                if any(association.get(field) for field in _OPTIONAL_IAM_FIELDS)
                else "No IAM trust or policy data supplied; trust scope and role "
                "permissions were not evaluated."
            )

        results.append(
            Result(
                check_id="SEC-010",
                severity="HIGH",
                resource=format_resource_id("pod-identity-association", namespace, service_account),
                status=status,
                detail=detail,
                category="security",
            )
        )
    return results


def run_security_checks(snapshot: ClusterSnapshot) -> list[Result]:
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
    results.extend(check_pod_identity_associations(snapshot.pod_identity_associations))
    return results
