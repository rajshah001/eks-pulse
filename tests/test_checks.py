"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

from eks_pulse.checks import (
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_cluster_wide_secret_readers,
    check_default_service_account,
    check_host_namespaces,
    check_namespace_pod_security,
    check_privileged_containers,
    check_resource_limits,
    check_run_as_non_root,
    format_resource_id,
    sanitize_name,
    sanitize_text,
)


def _pod(
    name: str = "app",
    namespace: str = "prod",
    spec: dict | None = None,
) -> dict:
    return {
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec or {},
    }


# --- Name sanitizing helpers ---


def test_sanitize_name_preserves_valid_k8s_identifiers() -> None:
    assert sanitize_name("ip-10-0-1-10.ec2.internal") == "ip-10-0-1-10.ec2.internal"
    assert sanitize_name("system:masters") == "system:masters"
    assert sanitize_name("user@example.com") == "user@example.com"


def test_sanitize_name_strips_ansi_control_and_unsafe_chars() -> None:
    raw = "\x1b[31mevil/pod\n<script>alert(1)</script>\x00\x1b[0m"
    cleaned = sanitize_name(raw)
    assert "\x1b" not in cleaned
    assert "\n" not in cleaned
    assert "/" not in cleaned
    assert "<" not in cleaned
    assert ">" not in cleaned
    assert cleaned == "evil_pod_script_alert_1_script"


def test_sanitize_name_fallback_and_truncation() -> None:
    assert sanitize_name(None) == "unknown"
    assert sanitize_name("   ") == "unknown"
    assert sanitize_name("///\x00\n", fallback="fallback-id") == "fallback-id"
    assert len(sanitize_name("a" * 200, max_len=32)) == 32


def test_format_resource_id_sanitizes_each_segment() -> None:
    rid = format_resource_id("prod/ns", "web\n0", "<ctr>")
    assert rid == "prod_ns/web_0/ctr"


def test_sanitize_text_strips_ansi_newlines_and_truncates() -> None:
    assert sanitize_text("\x1b[1mhello\n\tworld\x1b[0m") == "hello world"
    assert sanitize_text("abcdefghij", max_len=8) == "abcde..."
    assert sanitize_text(None) == ""


# --- SEC-001: Privileged containers ---


def test_sec001_privileged_containers_both_outcomes() -> None:
    pods = [
        _pod(
            "clean",
            spec={"containers": [{"name": "app", "securityContext": {"privileged": False}}]},
        ),
        _pod(
            "bad",
            spec={
                "containers": [{"name": "rootkit", "securityContext": {"privileged": True}}],
                "initContainers": [{"name": "setup", "securityContext": {"privileged": True}}],
            },
        ),
    ]
    results = check_privileged_containers(pods)
    by_res = {r.resource: r for r in results}
    assert by_res["prod/clean/app"].status == "PASS"
    assert by_res["prod/bad/rootkit"].status == "FAIL"
    assert by_res["prod/bad/rootkit"].severity == "CRITICAL"
    assert by_res["prod/bad/init:setup"].status == "FAIL"


# --- SEC-002: Host namespaces ---


def test_sec002_host_namespaces_both_outcomes() -> None:
    pods = [
        _pod("clean", spec={"hostNetwork": False, "hostPID": False, "hostIPC": False}),
        _pod("bad-net", spec={"hostNetwork": True}),
        _pod("bad-pid-ipc", spec={"hostPID": True, "hostIPC": True}),
    ]
    results = check_host_namespaces(pods)
    by_res = {r.resource: r for r in results}
    assert by_res["prod/clean"].status == "PASS"
    assert by_res["prod/bad-net"].status == "FAIL"
    assert "hostNetwork" in by_res["prod/bad-net"].detail
    assert by_res["prod/bad-pid-ipc"].status == "FAIL"
    assert "hostPID" in by_res["prod/bad-pid-ipc"].detail
    assert "hostIPC" in by_res["prod/bad-pid-ipc"].detail


# --- SEC-003: runAsNonRoot / non-zero runAsUser ---


def test_sec003_run_as_non_root_both_outcomes_and_inheritance() -> None:
    pods = [
        _pod(
            "pod-inherited",
            spec={
                "securityContext": {"runAsNonRoot": True},
                "containers": [
                    {"name": "ok"},
                    {"name": "override-root", "securityContext": {"runAsUser": 0}},
                ],
            },
        ),
        _pod(
            "uid-only",
            spec={"containers": [{"name": "ok-uid", "securityContext": {"runAsUser": 1000}}]},
        ),
        _pod(
            "missing",
            spec={
                "containers": [
                    {"name": "none"},
                    {"name": "bool-uid", "securityContext": {"runAsUser": True}},
                ]
            },
        ),
    ]
    results = check_run_as_non_root(pods)
    by_res = {r.resource: r for r in results}
    assert by_res["prod/pod-inherited/ok"].status == "PASS"
    assert by_res["prod/pod-inherited/override-root"].status == "FAIL"
    assert by_res["prod/uid-only/ok-uid"].status == "PASS"
    assert by_res["prod/missing/none"].status == "FAIL"
    assert by_res["prod/missing/bool-uid"].status == "FAIL"


# --- SEC-004: allowPrivilegeEscalation: false ---


def test_sec004_allow_privilege_escalation_both_outcomes() -> None:
    pods = [
        _pod(
            "clean",
            spec={
                "containers": [
                    {"name": "app", "securityContext": {"allowPrivilegeEscalation": False}}
                ]
            },
        ),
        _pod(
            "omitted",
            spec={"containers": [{"name": "app"}]},
        ),
        _pod(
            "explicit-true",
            spec={
                "containers": [
                    {"name": "app", "securityContext": {"allowPrivilegeEscalation": True}}
                ]
            },
        ),
    ]
    results = check_allow_privilege_escalation(pods)
    by_res = {r.resource: r for r in results}
    assert by_res["prod/clean/app"].status == "PASS"
    assert by_res["prod/omitted/app"].status == "FAIL"
    assert by_res["prod/explicit-true/app"].status == "FAIL"


# --- SEC-005: resources.limits ---


def test_sec005_resource_limits_pass_warn_fail() -> None:
    pods = [
        _pod(
            "clean",
            spec={
                "containers": [
                    {"name": "app", "resources": {"limits": {"cpu": "500m", "memory": "256Mi"}}}
                ]
            },
        ),
        _pod(
            "partial",
            spec={"containers": [{"name": "app", "resources": {"limits": {"memory": "256Mi"}}}]},
        ),
        _pod(
            "missing",
            spec={"containers": [{"name": "app", "resources": {"requests": {"cpu": "100m"}}}]},
        ),
    ]
    results = check_resource_limits(pods)
    by_res = {r.resource: r for r in results}
    assert by_res["prod/clean/app"].status == "PASS"
    assert by_res["prod/partial/app"].status == "WARN"
    assert by_res["prod/missing/app"].status == "FAIL"


# --- SEC-006: default service account with automount not disabled ---


def test_sec006_default_service_account_both_outcomes() -> None:
    pods = [
        _pod("dedicated-sa", spec={"serviceAccountName": "api-sa"}),
        _pod(
            "default-disabled",
            spec={"serviceAccountName": "default", "automountServiceAccountToken": False},
        ),
        _pod("implicit-default", spec={}),
        _pod(
            "explicit-default",
            spec={"serviceAccountName": "default", "automountServiceAccountToken": True},
        ),
    ]
    results = check_default_service_account(pods)
    by_res = {r.resource: r for r in results}
    assert by_res["prod/dedicated-sa"].status == "PASS"
    assert by_res["prod/default-disabled"].status == "PASS"
    assert by_res["prod/implicit-default"].status == "FAIL"
    assert by_res["prod/explicit-default"].status == "FAIL"


# --- SEC-007: Namespace Pod Security enforce label ---


def test_sec007_namespace_pod_security_pass_warn_fail() -> None:
    namespaces = [
        {
            "metadata": {
                "name": "payments",
                "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
            }
        },
        {
            "metadata": {
                "name": "ops",
                "labels": {"pod-security.kubernetes.io/enforce": "privileged"},
            }
        },
        {"metadata": {"name": "legacy", "labels": {"env": "prod"}}},
    ]
    results = check_namespace_pod_security(namespaces)
    by_res = {r.resource: r for r in results}
    assert by_res["namespace/payments"].status == "PASS"
    assert by_res["namespace/ops"].status == "WARN"
    assert by_res["namespace/legacy"].status == "FAIL"


# --- SEC-008: ClusterRoleBinding to cluster-admin or system:masters ---


def test_sec008_cluster_admin_bindings_both_outcomes() -> None:
    bindings = [
        {
            "metadata": {"name": "cluster-admin"},
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"kind": "Group", "name": "system:masters"}],
        },
        {
            "metadata": {"name": "system-sa-admin"},
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [
                {"kind": "ServiceAccount", "name": "aws-node", "namespace": "kube-system"}
            ],
        },
        {
            "metadata": {"name": "dev-readonly"},
            "roleRef": {"kind": "ClusterRole", "name": "view"},
            "subjects": [{"kind": "Group", "name": "developers"}],
        },
        {
            "metadata": {"name": "dev-admin-bad"},
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"kind": "User", "name": "alice"}],
        },
        {
            "metadata": {"name": "custom-masters-bad"},
            "roleRef": {"kind": "ClusterRole", "name": "edit"},
            "subjects": [{"kind": "Group", "name": "system:masters"}],
        },
    ]
    results = check_cluster_admin_bindings(bindings)
    by_res = {r.resource: r for r in results}
    assert by_res["clusterrolebinding/cluster-admin"].status == "PASS"
    assert by_res["clusterrolebinding/system-sa-admin"].status == "PASS"
    assert by_res["clusterrolebinding/dev-readonly"].status == "PASS"
    assert by_res["clusterrolebinding/dev-admin-bad"].status == "FAIL"
    assert by_res["clusterrolebinding/dev-admin-bad"].severity == "CRITICAL"
    assert by_res["clusterrolebinding/custom-masters-bad"].status == "FAIL"


# --- SEC-041: ClusterRoleBinding granting cluster-wide Secret list to non-system subjects ---


def _crb(name: str, role: str, *subjects: dict) -> dict:
    return {
        "metadata": {"name": name},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
        "subjects": list(subjects),
    }


def _role(name: str, *rules: object) -> dict:
    return {"metadata": {"name": name}, "rules": list(rules)}


def _group(name: str) -> dict:
    return {"kind": "Group", "name": name}


def _sa(namespace: str, name: str) -> dict:
    return {"kind": "ServiceAccount", "namespace": namespace, "name": name}


def _secret_rule(**overrides: object) -> dict:
    rule = {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch"]}
    rule.update(overrides)
    return rule


def test_sec041_flags_cluster_wide_secret_list_for_non_system_subjects() -> None:
    roles = [
        _role("secret-reader", _secret_rule()),
        _role("multi-rule-reader", _secret_rule(resources=["pods"]), _secret_rule(verbs=["list"])),
        _role("any-group-lister", _secret_rule(apiGroups=["*"], verbs=["watch", "list"])),
        _role("superuser", {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}),
        _role("null-resource-names", _secret_rule(verbs=["list"], resourceNames=None)),
    ]
    bindings = [
        _crb("dev-secret-reader", "secret-reader", _group("developers")),
        _crb("dev-multi-rule", "multi-rule-reader", {"kind": "User", "name": "alice"}),
        _crb("ci-any-group", "any-group-lister", _sa("ci", "pipeline")),
        _crb("mixed-subjects", "superuser", _sa("kube-system", "controller"), _group("developers")),
        _crb("null-resource-names", "null-resource-names", _group("developers")),
    ]
    results = check_cluster_wide_secret_readers(bindings, roles)
    assert [(r.status, r.severity) for r in results] == [("FAIL", "HIGH")] * len(bindings)
    by_res = {r.resource: r for r in results}
    assert "'secret-reader'" in by_res["clusterrolebinding/dev-secret-reader"].detail
    assert "Group:developers" in by_res["clusterrolebinding/dev-secret-reader"].detail
    assert "User:alice" in by_res["clusterrolebinding/dev-multi-rule"].detail
    assert "ServiceAccount:ci/pipeline" in by_res["clusterrolebinding/ci-any-group"].detail
    mixed_detail = by_res["clusterrolebinding/mixed-subjects"].detail
    assert "Group:developers" in mixed_detail
    assert "kube-system/controller" not in mixed_detail


def test_sec041_passes_roles_without_cluster_wide_secret_list() -> None:
    roles = [
        _role("pod-viewer", _secret_rule(resources=["pods"])),
        _role("secret-getter", _secret_rule(verbs=["get", "watch"])),
        _role("named-secret-lister", _secret_rule(verbs=["list"], resourceNames=["tls-client"])),
        _role("apps-wildcard", {"apiGroups": ["apps"], "resources": ["*"], "verbs": ["*"]}),
    ]
    names = [role["metadata"]["name"] for role in roles]
    bindings = [_crb(name, name, _group("developers")) for name in names]
    results = check_cluster_wide_secret_readers(bindings, roles)
    assert [(r.status, r.severity) for r in results] == [("PASS", "HIGH")] * len(bindings)
    assert [r.resource for r in results] == [f"clusterrolebinding/{name}" for name in names]


def test_sec041_skips_sec008_reported_and_absent_role_bindings() -> None:
    alice = {"kind": "User", "name": "alice"}
    roles = [
        _role("cluster-admin", {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}),
        _role("secret-reader", _secret_rule()),
    ]
    bindings = [
        _crb("dev-cluster-admin", "cluster-admin", alice),
        _crb("custom-masters", "secret-reader", _group("system:masters"), alice),
        _crb("dangling", "missing-role", alice),
    ]
    assert check_cluster_wide_secret_readers(bindings, roles) == []


def test_sec041_passes_bindings_to_system_subjects_only() -> None:
    roles = [_role("secret-reader", _secret_rule())]
    bindings = [
        _crb("kube-system-reader", "secret-reader", _sa("kube-system", "sync")),
        _crb("authenticated-reader", "secret-reader", _group("system:authenticated")),
    ]
    results = check_cluster_wide_secret_readers(bindings, roles)
    assert [(r.resource, r.status) for r in results] == [
        ("clusterrolebinding/kube-system-reader", "PASS"),
        ("clusterrolebinding/authenticated-reader", "PASS"),
    ]


def test_sec041_tolerates_malformed_rules_without_raising() -> None:
    alice = {"kind": "User", "name": "alice"}
    roles = [
        {"metadata": None, "rules": [_secret_rule()]},
        _role(
            "untyped",
            "junk",
            None,
            # Each malformed field must be ignored rather than match or raise.
            _secret_rule(verbs={"list": True}),
            _secret_rule(verbs=["get", {"list": True}]),
            _secret_rule(resources={"secrets": 1}),
            _secret_rule(apiGroups={"": 1}),
        ),
        _role("ruleless"),
    ]
    bindings = [_crb("dev-untyped", "untyped", alice), _crb("dev-ruleless", "ruleless", alice)]
    results = check_cluster_wide_secret_readers(bindings, roles)
    assert [(r.resource, r.status) for r in results] == [
        ("clusterrolebinding/dev-untyped", "PASS"),
        ("clusterrolebinding/dev-ruleless", "PASS"),
    ]
