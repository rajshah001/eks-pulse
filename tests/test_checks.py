"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

import pytest

from eks_pulse.checks import (
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_default_service_account,
    check_host_namespaces,
    check_namespace_pod_security,
    check_privileged_containers,
    check_rbac_pod_exec,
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


# --- SEC-052: RBAC grants on pod exec/attach/portforward/proxy subresources ---


def _rbac_rule(api_groups: list[str], resources: list[str], verbs: list[str]) -> dict:
    return {"apiGroups": api_groups, "resources": resources, "verbs": verbs}


def _rbac_role(
    name: str,
    rules: list,
    *,
    kind: str = "ClusterRole",
    namespace: str | None = None,
) -> dict:
    metadata = {"name": name} if namespace is None else {"name": name, "namespace": namespace}
    return {"kind": kind, "metadata": metadata, "rules": rules}


def test_sec052_rbac_pod_exec_passes_clean_roles_and_skips_system_roles() -> None:
    cluster_roles = [
        _rbac_role(
            "pod-reader", [_rbac_rule([""], ["pods", "services"], ["get", "list", "watch"])]
        ),
        _rbac_role("log-reader", [_rbac_rule([""], ["pods", "pods/log"], ["get", "list"])]),
        _rbac_role("apps-only", [_rbac_rule(["apps"], ["deployments", "pods/exec"], ["create"])]),
        _rbac_role("read-only-exec", [_rbac_rule([""], ["pods/exec", "pods/attach"], ["get"])]),
        _rbac_role("pod-writer", [_rbac_rule([""], ["pods", "*/log"], ["*"])]),
        _rbac_role("system:aggregate-to-edit", [_rbac_rule([""], ["pods/exec"], ["create"])]),
        _rbac_role("edit", [_rbac_rule([""], ["pods/exec", "pods/attach"], ["create"])]),
        _rbac_role("admin", [_rbac_rule(["*"], ["*"], ["*"])]),
        _rbac_role("cluster-admin", [_rbac_rule(["*"], ["*"], ["*"])]),
    ]
    roles = [
        _rbac_role(
            "deployer",
            [_rbac_rule([""], ["pods"], ["get", "list"])],
            kind="Role",
            namespace="prod",
        ),
        _rbac_role(
            "exec-helper",
            [_rbac_rule([""], ["pods/exec"], ["create"])],
            kind="Role",
            namespace="kube-system",
        ),
    ]
    results = check_rbac_pod_exec(cluster_roles, roles, [], [])
    by_res = {r.resource: r for r in results}
    assert set(by_res) == {
        "clusterrole/pod-reader",
        "clusterrole/log-reader",
        "clusterrole/apps-only",
        "clusterrole/read-only-exec",
        "clusterrole/pod-writer",
        "role/prod/deployer",
    }
    assert all(r.status == "PASS" for r in results)
    assert all(
        (r.check_id, r.severity, r.category) == ("SEC-052", "HIGH", "security") for r in results
    )


def test_sec052_rbac_pod_exec_flags_grants_and_lists_bound_subjects() -> None:
    cluster_roles = [
        _rbac_role("ci-exec", [_rbac_rule([""], ["pods/exec"], ["create"])]),
        _rbac_role("support", [_rbac_rule(["*"], ["pods/proxy", "pods/portforward"], ["*"])]),
    ]
    roles = [
        _rbac_role(
            "attach-debugger",
            [_rbac_rule([""], ["pods/attach"], ["create"])],
            kind="Role",
            namespace="prod",
        ),
        _rbac_role(
            "attach-debugger",
            [_rbac_rule([""], ["pods"], ["get"])],
            kind="Role",
            namespace="staging",
        ),
    ]
    cluster_role_bindings = [
        {
            "metadata": {"name": "ci-exec"},
            "roleRef": {"kind": "ClusterRole", "name": "ci-exec"},
            "subjects": [{"kind": "Group", "name": "contractors"}, {"kind": "User", "name": "bob"}],
        }
    ]
    role_bindings = [
        {
            "metadata": {"name": "ci-exec", "namespace": "dev"},
            "roleRef": {"kind": "ClusterRole", "name": "ci-exec"},
            "subjects": [{"kind": "ServiceAccount", "name": "ci-runner", "namespace": "dev"}],
        },
        {
            "metadata": {"name": "attach-debugger", "namespace": "prod"},
            "roleRef": {"kind": "Role", "name": "attach-debugger"},
            "subjects": [{"kind": "User", "name": "alice"}, "not-a-subject"],
        },
        {
            "metadata": {"name": "attach-debugger", "namespace": "staging"},
            "roleRef": {"kind": "Role", "name": "attach-debugger"},
            "subjects": [{"kind": "User", "name": "mallory"}],
        },
    ]
    results = check_rbac_pod_exec(cluster_roles, roles, cluster_role_bindings, role_bindings)
    by_res = {r.resource: r for r in results}

    assert by_res["clusterrole/ci-exec"].status == "FAIL"
    assert by_res["clusterrole/ci-exec"].detail == (
        "ClusterRole grants create on pods/exec; "
        "bound to Group:contractors, User:bob, ServiceAccount:dev/ci-runner."
    )
    assert by_res["clusterrole/support"].status == "FAIL"
    assert by_res["clusterrole/support"].detail == (
        "ClusterRole grants * on pods/portforward, pods/proxy; "
        "not bound to any subject in the snapshot."
    )
    assert by_res["role/prod/attach-debugger"].status == "FAIL"
    assert by_res["role/prod/attach-debugger"].detail == (
        "Role grants create on pods/attach; bound to User:alice."
    )
    # A RoleBinding only grants same-namespace Roles: mallory binds the staging role, not prod's.
    assert by_res["role/staging/attach-debugger"].status == "PASS"


@pytest.mark.parametrize("resource", ["pods/exec", "pods/*", "*/attach", "*/*", "*"])
@pytest.mark.parametrize("api_group", ["", "*"])
@pytest.mark.parametrize("verb", ["create", "*"])
def test_sec052_rbac_pod_exec_matches_wildcard_rule_forms(
    resource: str, api_group: str, verb: str
) -> None:
    role = _rbac_role("r", [_rbac_rule([api_group], [resource], [verb])])
    assert check_rbac_pod_exec([role], [], [], [])[0].status == "FAIL"


def test_sec052_rbac_pod_exec_evaluates_namespaced_roles_named_like_builtins() -> None:
    role = _rbac_role(
        "edit", [_rbac_rule([""], ["pods/exec"], ["create"])], kind="Role", namespace="prod"
    )
    results = check_rbac_pod_exec([], [role], [], [])
    assert [(r.resource, r.status) for r in results] == [("role/prod/edit", "FAIL")]


def test_sec052_rbac_pod_exec_tolerates_malformed_manifests_and_empty_inputs() -> None:
    assert check_rbac_pod_exec([], [], [], []) == []

    cluster_roles = [
        {"metadata": {"name": "no-rules"}},
        {"metadata": {"name": "rules-not-a-list"}, "rules": {"apiGroups": [""]}},
        {
            "metadata": {"name": "junk-rule"},
            "rules": [
                "not-a-rule",
                None,
                {
                    "apiGroups": [""],
                    "resources": [None, 7, "pods/exec"],
                    "verbs": [{"v": 1}, "create"],
                },
            ],
        },
        {"metadata": {"name": ["unhashable-name"]}, "rules": []},
    ]
    roles = [{"rules": [{"resources": ["pods/exec"], "verbs": ["create"]}]}]
    bindings = [{"roleRef": {"kind": "ClusterRole", "name": ["unhashable"]}}]
    results = check_rbac_pod_exec(cluster_roles, roles, bindings, [])
    assert [r.status for r in results] == ["PASS", "PASS", "FAIL", "PASS", "PASS"]
