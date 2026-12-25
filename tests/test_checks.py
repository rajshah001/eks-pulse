"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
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
    assert len(results) == 5
    assert {r.check_id for r in results} == {"SEC-003"}
    assert {r.severity for r in results} == {"HIGH"}
    assert {r.category for r in results} == {"security"}
    assert by_res["prod/pod-inherited/ok"].status == "PASS"
    assert by_res["prod/pod-inherited/override-root"].status == "FAIL"
    assert by_res["prod/pod-inherited/override-root"].detail == "Container sets runAsUser=0 (root)."
    assert by_res["prod/uid-only/ok-uid"].status == "PASS"
    missing_detail = "Container does not set runAsNonRoot=true or a non-zero runAsUser."
    assert by_res["prod/missing/none"].status == "FAIL"
    assert by_res["prod/missing/none"].detail == missing_detail
    assert by_res["prod/missing/bool-uid"].status == "FAIL"
    assert by_res["prod/missing/bool-uid"].detail == missing_detail


def test_sec003_init_and_ephemeral_containers_are_checked() -> None:
    pods = [
        _pod(
            "mixed",
            spec={
                "securityContext": {"runAsNonRoot": True},
                "containers": [
                    {"name": "app"},
                    {"name": "root-app", "securityContext": {"runAsUser": 0}},
                ],
                "initContainers": [
                    {"name": "setup"},
                    {"name": "root-init", "securityContext": {"runAsUser": 0}},
                ],
                "ephemeralContainers": [
                    {"name": "inspect"},
                    {"name": "root-debugger", "securityContext": {"runAsUser": 0}},
                ],
            },
        )
    ]
    results = check_run_as_non_root(pods)
    assert len(results) == 6
    assert {r.resource: r.status for r in results} == {
        "prod/mixed/app": "PASS",
        "prod/mixed/root-app": "FAIL",
        "prod/mixed/init:setup": "PASS",
        "prod/mixed/init:root-init": "FAIL",
        "prod/mixed/ephemeral:inspect": "PASS",
        "prod/mixed/ephemeral:root-debugger": "FAIL",
    }
    assert all("runAsUser=0" in r.detail for r in results if r.status == "FAIL")


def test_sec003_pod_level_context_is_inherited_and_overridable() -> None:
    pods = [
        _pod(
            "pod-uid",
            spec={"securityContext": {"runAsUser": 1000}, "containers": [{"name": "app"}]},
        ),
        _pod(
            "pod-non-root",
            spec={
                "securityContext": {"runAsNonRoot": True},
                "containers": [
                    {"name": "inherits"},
                    {"name": "opts-out", "securityContext": {"runAsNonRoot": False}},
                ],
            },
        ),
        _pod(
            "pod-root",
            spec={
                "securityContext": {"runAsUser": 0},
                "containers": [
                    {"name": "inherits"},
                    {"name": "overrides", "securityContext": {"runAsUser": 1000}},
                ],
            },
        ),
    ]
    results = check_run_as_non_root(pods)
    by_res = {r.resource: r for r in results}
    assert by_res["prod/pod-uid/app"].status == "PASS"
    assert by_res["prod/pod-non-root/inherits"].status == "PASS"
    assert by_res["prod/pod-non-root/opts-out"].status == "FAIL"
    assert by_res["prod/pod-root/inherits"].status == "FAIL"
    assert by_res["prod/pod-root/inherits"].detail == "Container sets runAsUser=0 (root)."
    assert by_res["prod/pod-root/overrides"].status == "PASS"


def test_sec003_only_boolean_true_and_positive_integers_count() -> None:
    pods = [
        _pod(
            "non-canonical",
            spec={
                "containers": [
                    {"name": "null-uid", "securityContext": {"runAsUser": None}},
                    {"name": "string-uid", "securityContext": {"runAsUser": "1000"}},
                    {"name": "negative-uid", "securityContext": {"runAsUser": -1}},
                    {"name": "string-non-root", "securityContext": {"runAsNonRoot": "true"}},
                    {"name": "numeric-non-root", "securityContext": {"runAsNonRoot": 1}},
                    {"name": "boolean-non-root", "securityContext": {"runAsNonRoot": True}},
                ]
            },
        )
    ]
    results = check_run_as_non_root(pods)
    assert {r.resource: r.status for r in results} == {
        "prod/non-canonical/null-uid": "FAIL",
        "prod/non-canonical/string-uid": "FAIL",
        "prod/non-canonical/negative-uid": "FAIL",
        "prod/non-canonical/string-non-root": "FAIL",
        "prod/non-canonical/numeric-non-root": "FAIL",
        "prod/non-canonical/boolean-non-root": "PASS",
    }


def test_sec003_is_catalogued_and_included_in_run_security_checks() -> None:
    assert CHECK_DESCRIPTIONS["SEC-003"][:2] == ("security", "HIGH")

    snapshot = ClusterSnapshot(
        pods=[
            _pod(
                "root", spec={"containers": [{"name": "app", "securityContext": {"runAsUser": 0}}]}
            )
        ],
        nodes=[],
        namespaces=[],
        cluster_role_bindings=[],
    )
    sec003 = [r for r in run_security_checks(snapshot) if r.check_id == "SEC-003"]
    assert [(r.resource, r.status, r.severity) for r in sec003] == [
        ("prod/root/app", "FAIL", "HIGH")
    ]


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
