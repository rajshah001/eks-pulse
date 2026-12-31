"""Pure Kubernetes and IRSA security posture checks and name-sanitizing helpers."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import unquote

from eks_pulse.collect import IAM_ROLES_FILENAME, ClusterSnapshot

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

_IRSA_ROLE_ARN_ANNOTATION = "eks.amazonaws.com/role-arn"
_STS_AUDIENCE = "sts.amazonaws.com"
_SERVICE_ACCOUNT_SUBJECT_PREFIX = "system:serviceaccount:"
_SCOPING_OPERATORS = frozenset({"StringEquals", "StringLike"})
_PLACEHOLDER_OIDC_PROVIDER = "oidc.eks.<region>.amazonaws.com/id/<oidc-id>"

_EKS_OIDC_HOST_RE = re.compile(r"^oidc\.eks\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$")
_FEDERATED_ARN_RE = re.compile(r"^arn:[^:]*:iam::[^:]*:oidc-provider/([^/]+)(/.*)?", re.DOTALL)
_OIDC_PROVIDER_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._~-]+)+")
_ROLE_ARN_RE = re.compile(r"^arn:[^:]*:iam::[^:]*:role/(?:.*/)?([^/]+)$")
_SERVICE_ACCOUNT_SUBJECT_RE = re.compile(r"^system:serviceaccount:([^:]*):(.*)")
_WILDCARD_SPLIT_RE = re.compile(r"[*?]")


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
    "SEC-062": (
        "security",
        "HIGH",
        "IRSA role trust policy lacks a scoped :sub or :aud condition or allows a wildcard subject",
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


def _policy_text(value: Any, max_len: int = 96) -> str:
    """Sanitize untrusted policy text for a detail string without terminal markup."""
    return sanitize_text(value, max_len=max_len).replace("[", "(").replace("]", ")")


def _parse_trust_policy(raw: Any) -> dict[str, Any] | None:
    """Decode a trust policy supplied as an object, a JSON string, or URL-encoded JSON."""
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return None
    for text in (raw, unquote(raw)):
        try:
            policy = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(policy, dict):
            return policy
    return None


def _federated_principals(statement: dict[str, Any]) -> list[str]:
    principal = statement.get("Principal")
    if isinstance(principal, str):
        return [principal]
    federated = _as_dict(principal).get("Federated")
    if isinstance(federated, str):
        return [federated]
    return [item for item in _as_list(federated) if isinstance(item, str)]


def _eks_oidc_host(principal: str) -> str | None:
    match = _FEDERATED_ARN_RE.match(principal)
    if match and _EKS_OIDC_HOST_RE.fullmatch(match.group(1)):
        return match.group(1)
    return None


def _eks_oidc_provider(principal: str) -> str | None:
    """Return the ``<host>/id/<id>`` OIDC provider named by a Federated principal ARN.

    IAM evaluates a web identity token's ``:sub`` and ``:aud`` claims under the keys
    of the provider's full path, so the host alone is never enough. The path is
    returned verbatim only when every segment is URL-safe; anything else yields None
    so the caller suggests a placeholder rather than a provider that does not exist.
    """
    match = _FEDERATED_ARN_RE.match(principal)
    if match is None or _EKS_OIDC_HOST_RE.fullmatch(match.group(1)) is None:
        return None
    host, path = match.groups()
    if path is None or _OIDC_PROVIDER_PATH_RE.fullmatch(path) is None:
        return None
    return host + path


def _is_web_identity_action(action: Any) -> bool:
    names = [action] if isinstance(action, str) else _as_list(action)
    for name in names:
        if not isinstance(name, str):
            continue
        pattern = "".join(
            ".*" if char == "*" else "." if char == "?" else re.escape(char)
            for char in name.strip().lower()
        )
        if re.fullmatch(pattern, "sts:assumerolewithwebidentity"):
            return True
    return False


def _is_web_identity_grant(statement: dict[str, Any]) -> bool:
    """Return True when a statement lets EKS web identities call AssumeRoleWithWebIdentity."""
    if statement.get("Effect") != "Allow" or not _is_web_identity_action(statement.get("Action")):
        return False
    return any(
        _WILDCARD_SPLIT_RE.search(principal) is not None or _eks_oidc_host(principal) is not None
        for principal in _federated_principals(statement)
    )


def _web_identity_grants(policy: dict[str, Any]) -> list[tuple[int, dict[str, Any]]]:
    """Return (1-based statement number, statement) for each EKS web identity grant."""
    statements = policy.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    return [
        (number, statement)
        for number, statement in enumerate(_as_list(statements), start=1)
        if isinstance(statement, dict) and _is_web_identity_grant(statement)
    ]


def _scoping_values(statement: dict[str, Any], claim: str) -> list[tuple[str, str]]:
    """Return (operator, value) pairs for StringEquals/StringLike keys naming an OIDC claim."""
    pairs: list[tuple[str, str]] = []
    for operator, block in _as_dict(statement.get("Condition")).items():
        if operator not in _SCOPING_OPERATORS:
            continue
        for key, raw in _as_dict(block).items():
            if isinstance(key, str) and key.endswith(f":{claim}"):
                values = [raw] if isinstance(raw, str) else _as_list(raw)
                pairs.extend((operator, value) for value in values if isinstance(value, str))
    return pairs


def _subject_scope(operator: str, value: str) -> tuple[str, str | None]:
    """Classify a ``:sub`` value as exact, literal_wildcard, namespace, or cluster scope."""
    if not _WILDCARD_SPLIT_RE.search(value):
        return "exact", None
    if operator == "StringEquals":
        return "literal_wildcard", None

    match = _SERVICE_ACCOUNT_SUBJECT_RE.match(value)
    if match is None:
        # Without a "<namespace>:<name>" tail the wildcard still reaches every service
        # account as long as the literal head stays inside the subject prefix.
        head = _WILDCARD_SPLIT_RE.split(value, maxsplit=1)[0]
        prefix = _SERVICE_ACCOUNT_SUBJECT_PREFIX
        reaches_subjects = prefix.startswith(head) or (
            head.startswith(prefix) and ":" not in head.removeprefix(prefix)
        )
        return ("cluster" if reaches_subjects else "exact"), None

    namespace, _ = match.groups()
    if _WILDCARD_SPLIT_RE.search(namespace):
        return "cluster", None
    return "namespace", namespace


def _assess_web_identity_grant(statement: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Return (failures, warnings) for one statement granting sts:AssumeRoleWithWebIdentity."""
    failures: list[str] = []
    warnings: list[str] = []

    subjects = _scoping_values(statement, "sub")
    if not subjects:
        failures.append(
            'has no ":sub" StringEquals/StringLike condition, '
            "so any service account in the cluster can assume it"
        )
    for operator, value in subjects:
        scope, namespace = _subject_scope(operator, value)
        quoted = f'{operator} "{_policy_text(value)}"'
        if scope == "cluster":
            failures.append(f'":sub" {quoted} matches any service account in the cluster')
        elif scope == "namespace":
            warnings.append(
                f'":sub" {quoted} matches multiple service accounts '
                f'in namespace "{_policy_text(namespace)}"'
            )
        elif scope == "literal_wildcard":
            warnings.append(f'":sub" {quoted} is a literal that matches no service account')

    audiences = [value for _, value in _scoping_values(statement, "aud")]
    if not any(_WILDCARD_SPLIT_RE.search(value) is None for value in audiences):
        warnings.append(f'has no exact ":aud" condition such as "{_STS_AUDIENCE}"')
    return failures, warnings


def _expected_condition(
    grants: list[tuple[int, dict[str, Any]]],
    namespace: str,
    name: str,
) -> str:
    """Serialize the least-privilege Condition block for one ServiceAccount.

    The keys name the OIDC provider from the role's own trust policy. When no grant
    names one they fall back to placeholders, never to a bare host.
    """
    providers = [
        provider
        for _, statement in grants
        for principal in _federated_principals(statement)
        if (provider := _eks_oidc_provider(principal))
    ]
    provider = providers[0] if providers else _PLACEHOLDER_OIDC_PROVIDER
    return json.dumps(
        {
            "StringEquals": {
                f"{provider}:sub": f"{_SERVICE_ACCOUNT_SUBJECT_PREFIX}{namespace}:{name}",
                f"{provider}:aud": _STS_AUDIENCE,
            }
        }
    )


def check_irsa_trust_policies(
    service_accounts: list[dict[str, Any]],
    iam_roles: list[dict[str, Any]] | None,
) -> list[Result]:
    """SEC-062: Flag IRSA ServiceAccounts whose IAM role trust policy is not tightly scoped.

    ServiceAccounts without an ``eks.amazonaws.com/role-arn`` annotation, and annotated
    ServiceAccounts whose role never grants ``sts:AssumeRoleWithWebIdentity`` to an EKS
    OIDC provider, produce no result. A trust policy that cannot be read is WARN, not PASS.
    """
    roles_by_arn: dict[str, dict[str, Any]] = {}
    for role in iam_roles or []:
        arn = _as_dict(role).get("Arn")
        if isinstance(arn, str) and arn.strip():
            roles_by_arn.setdefault(arn.strip(), _as_dict(role))

    results: list[Result] = []
    for service_account in service_accounts:
        meta = _as_dict(service_account.get("metadata"))
        raw_arn = _as_dict(meta.get("annotations")).get(_IRSA_ROLE_ARN_ANNOTATION)
        if not isinstance(raw_arn, str) or not raw_arn.strip():
            continue

        role_arn = raw_arn.strip()
        namespace = sanitize_name(meta.get("namespace"), fallback="default")
        name = sanitize_name(meta.get("name"), fallback="unknown-serviceaccount")
        resource_id = format_resource_id("serviceaccount", namespace, name)
        arn_match = _ROLE_ARN_RE.match(role_arn)
        arn_name = sanitize_name(arn_match.group(1), fallback="") if arn_match else ""
        role = roles_by_arn.get(role_arn)
        role_name = sanitize_name(
            _as_dict(role).get("RoleName") or arn_name, fallback="unknown-role"
        )
        export_name = role_name if role is not None else arn_name

        policy = None if role is None else _parse_trust_policy(role.get("AssumeRolePolicyDocument"))
        if policy is None:
            if role is None:
                supplied = (
                    "was not supplied" if iam_roles is None else "has no record for this role"
                )
                problem = f"{IAM_ROLES_FILENAME} {supplied} ({_policy_text(role_arn, max_len=200)})"
            else:
                problem = f'trust policy of role "{role_name}" is missing or not decodable JSON'
            detail = f"Cannot verify IRSA trust policy: {problem}."
            if export_name:
                detail += (
                    f" Export it with: aws iam get-role --role-name {export_name} --output json"
                )
            results.append(
                Result(
                    check_id="SEC-062",
                    severity="HIGH",
                    resource=resource_id,
                    status="WARN",
                    detail=detail,
                    category="security",
                )
            )
            continue

        grants = _web_identity_grants(policy)
        if not grants:
            continue

        findings: dict[str, list[str]] = {"FAIL": [], "WARN": []}
        for number, statement in grants:
            statement_failures, statement_warnings = _assess_web_identity_grant(statement)
            prefix = f"statement {number}: " if len(grants) > 1 else ""
            findings["FAIL"].extend(prefix + item for item in statement_failures)
            findings["WARN"].extend(prefix + item for item in statement_warnings)

        status: Status = "PASS"
        detail = (
            f'IRSA role "{role_name}" trust policy scopes ":sub" to exact service accounts '
            'and pins ":aud" on every sts:AssumeRoleWithWebIdentity statement.'
        )
        if findings["FAIL"] or findings["WARN"]:
            status = "FAIL" if findings["FAIL"] else "WARN"
            detail = (
                f'IRSA role "{role_name}": '
                f"{'; '.join([*findings['FAIL'], *findings['WARN']])}. "
                f"Use {_expected_condition(grants, namespace, name)}"
            )
        results.append(
            Result(
                check_id="SEC-062",
                severity="HIGH",
                resource=resource_id,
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
    results.extend(check_irsa_trust_policies(snapshot.service_accounts, snapshot.iam_roles))
    return results
