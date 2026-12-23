"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_control_plane_role_bindings,
    check_default_service_account,
    check_host_namespaces,
    check_namespace_pod_security,
    check_privileged_containers,
    check_resource_limits,
    check_run_as_non_root,
    format_resource_id,
    run_security_checks,
    sanitize_name,
    sanitize_text,
)
from eks_pulse.collect import ClusterSnapshot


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


# --- SEC-033: ClusterRoleBinding to control-plane roles ---


def test_sec033_control_plane_role_bindings_both_outcomes() -> None:
    bindings = [
        {
            "metadata": {"name": "system:kube-controller-manager"},
            "roleRef": {"kind": "ClusterRole", "name": "system:kube-controller-manager"},
            "subjects": [{"kind": "User", "name": "system:kube-controller-manager"}],
        },
        {
            "metadata": {"name": "system:node"},
            "roleRef": {"kind": "ClusterRole", "name": "system:node"},
            "subjects": [{"kind": "Group", "name": "system:nodes"}],
        },
        {
            "metadata": {"name": "system:node-proxier"},
            "roleRef": {"kind": "ClusterRole", "name": "system:node-proxier"},
            "subjects": [{"kind": "User", "name": "system:kube-proxy"}],
        },
        {
            "metadata": {"name": "system:kube-scheduler"},
            "roleRef": {"kind": "ClusterRole", "name": "system:kube-scheduler"},
            "subjects": [{"kind": "User", "name": "system:kube-scheduler"}],
        },
        {
            "metadata": {"name": "dev-controller-manager-user-bad"},
            "roleRef": {"kind": "ClusterRole", "name": "system:kube-controller-manager"},
            "subjects": [{"kind": "User", "name": "alice"}],
        },
        {
            "metadata": {"name": "dev-scheduler-group-bad"},
            "roleRef": {"kind": "ClusterRole", "name": "system:kube-scheduler"},
            "subjects": [{"kind": "Group", "name": "developers"}],
        },
        {
            "metadata": {"name": "dev-node-sa-bad"},
            "roleRef": {"kind": "ClusterRole", "name": "system:node"},
            "subjects": [{"kind": "ServiceAccount", "name": "ci-runner", "namespace": "default"}],
        },
        {
            "metadata": {"name": "dev-node-proxier-mixed-bad"},
            "roleRef": {"kind": "ClusterRole", "name": "system:node-proxier"},
            "subjects": [
                {"kind": "User", "name": "system:kube-proxy"},
                {"kind": "ServiceAccount", "name": "proxy-helper", "namespace": "kube-system"},
                {"kind": "Group", "name": "contractors"},
            ],
        },
        {
            "metadata": {"name": "dev-readonly"},
            "roleRef": {"kind": "ClusterRole", "name": "view"},
            "subjects": [{"kind": "Group", "name": "developers"}],
        },
    ]
    results = check_control_plane_role_bindings(bindings)
    by_res = {r.resource: r for r in results}

    assert len(results) == len(bindings)
    assert {r.check_id for r in results} == {"SEC-033"}
    assert {r.severity for r in results} == {"HIGH"}
    assert {r.category for r in results} == {"security"}

    assert by_res["clusterrolebinding/system:kube-controller-manager"].status == "PASS"
    assert by_res["clusterrolebinding/system:node"].status == "PASS"
    assert by_res["clusterrolebinding/system:node-proxier"].status == "PASS"
    assert by_res["clusterrolebinding/system:kube-scheduler"].status == "PASS"
    assert by_res["clusterrolebinding/dev-readonly"].status == "PASS"

    user_fail = by_res["clusterrolebinding/dev-controller-manager-user-bad"]
    assert user_fail.status == "FAIL"
    assert "system:kube-controller-manager" in user_fail.detail
    assert "User:alice" in user_fail.detail

    group_fail = by_res["clusterrolebinding/dev-scheduler-group-bad"]
    assert group_fail.status == "FAIL"
    assert "Group:developers" in group_fail.detail

    sa_fail = by_res["clusterrolebinding/dev-node-sa-bad"]
    assert sa_fail.status == "FAIL"
    assert "ServiceAccount:default/ci-runner" in sa_fail.detail

    mixed_fail = by_res["clusterrolebinding/dev-node-proxier-mixed-bad"]
    assert mixed_fail.status == "FAIL"
    assert "system:node-proxier" in mixed_fail.detail
    assert "Group:contractors" in mixed_fail.detail
    assert "system:kube-proxy" not in mixed_fail.detail
    assert "proxy-helper" not in mixed_fail.detail


def test_sec033_tolerates_malformed_bindings_and_empty_subjects() -> None:
    bindings = [
        # Upstream ships the default system:node binding with no subjects.
        {
            "metadata": {"name": "system:node"},
            "roleRef": {"kind": "ClusterRole", "name": "system:node"},
        },
        {},
        {"roleRef": "system:node", "subjects": "system:nodes"},
        {
            "metadata": {"name": "\x1b[31mbad"},
            "roleRef": {"kind": "ClusterRole", "name": "system:node"},
            "subjects": [{"kind": "User"}, "junk", None],
        },
    ]
    results = check_control_plane_role_bindings(bindings)

    assert [r.status for r in results] == ["PASS", "PASS", "PASS", "FAIL"]
    assert [r.resource for r in results] == [
        "clusterrolebinding/system:node",
        "clusterrolebinding/unknown-binding",
        "clusterrolebinding/unknown-binding",
        "clusterrolebinding/bad",
    ]
    assert "system:node" in results[3].detail
    assert "User:unknown" in results[3].detail
    assert check_control_plane_role_bindings([]) == []


def test_sec033_registered_and_run_with_sec008_in_aggregate_path() -> None:
    assert CHECK_DESCRIPTIONS["SEC-033"][:2] == ("security", "HIGH")

    snapshot = ClusterSnapshot(
        pods=[],
        nodes=[],
        namespaces=[],
        cluster_role_bindings=[
            {
                "metadata": {"name": "dev-scheduler-bad"},
                "roleRef": {"kind": "ClusterRole", "name": "system:kube-scheduler"},
                "subjects": [{"kind": "User", "name": "alice"}],
            }
        ],
    )
    by_check = {r.check_id: r for r in run_security_checks(snapshot)}

    # SEC-008 only covers cluster-admin and system:masters, so it passes here.
    assert by_check["SEC-008"].status == "PASS"
    assert by_check["SEC-033"].status == "FAIL"
