"""Unit tests for Kubernetes and EKS security checks and name sanitizing helpers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_cluster_endpoint_and_logging,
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

FIXTURES_DIR = Path(__file__).parent / "fixtures"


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


# --- SEC-058: EKS control plane logging and public API endpoint ---


def _load_cluster_fixture(rel_path: str) -> dict:
    data = json.loads((FIXTURES_DIR / rel_path).read_text(encoding="utf-8"))
    return data["cluster"]


def test_sec058_is_skipped_without_cluster_data() -> None:
    assert check_cluster_endpoint_and_logging(None) == []


@pytest.mark.parametrize(
    ("rel_path", "status", "detail"),
    [
        (
            "eks-cluster/cluster.json",
            "FAIL",
            "Public API endpoint is unrestricted (publicAccessCidrs: 0.0.0.0/0). "
            "Control plane logging is disabled for: api, audit, authenticator.",
        ),
        (
            "eks-describe-cluster/pass_private.json",
            "PASS",
            "Public API endpoint is disabled (endpointPublicAccess=false). "
            "Control plane logging is enabled for api, audit, authenticator.",
        ),
        (
            "eks-describe-cluster/pass_private_stale_cidr.json",
            "PASS",
            "Public API endpoint is disabled (endpointPublicAccess=false). "
            "Control plane logging is enabled for api, audit, authenticator.",
        ),
        (
            "eks-describe-cluster/pass_public_restricted.json",
            "PASS",
            "Public API endpoint is restricted to publicAccessCidrs: "
            "198.51.100.7/32, 203.0.113.0/24. "
            "Control plane logging is enabled for api, audit, authenticator.",
        ),
        (
            "eks-describe-cluster/fail_private_no_audit_logs.json",
            "FAIL",
            "Public API endpoint is disabled (endpointPublicAccess=false). "
            "Control plane logging is disabled for: api, audit, authenticator.",
        ),
        (
            "eks-describe-cluster/fail_ipv6_unrestricted.json",
            "FAIL",
            "Public API endpoint is unrestricted (publicAccessCidrs: ::/0, 0.0.0.0/0). "
            "Control plane logging is enabled for api, audit, authenticator.",
        ),
        (
            "eks-describe-cluster/warn_partial_logging.json",
            "WARN",
            "Public API endpoint is restricted to publicAccessCidrs: 203.0.113.0/24. "
            "Control plane logging is disabled for: api.",
        ),
        (
            "eks-describe-cluster/warn_creating_cluster.json",
            "WARN",
            "Could not determine public API endpoint exposure "
            "(publicAccessCidrs is missing or not a list). "
            "Control plane logging is enabled for api, audit, authenticator.",
        ),
    ],
)
def test_sec058_describe_cluster_fixtures(rel_path: str, status: str, detail: str) -> None:
    cluster = _load_cluster_fixture(rel_path)

    (result,) = check_cluster_endpoint_and_logging(cluster)

    assert result.check_id == "SEC-058"
    assert result.severity == "HIGH"
    assert result.category == "security"
    assert result.status == status
    assert result.resource == f"cluster/{cluster['name']}"
    assert result.detail == detail


def test_sec058_warns_instead_of_passing_on_missing_or_invalid_config() -> None:
    all_logs = {"clusterLogging": [{"types": ["api", "audit", "authenticator"], "enabled": True}]}
    endpoint_cases = {
        "no resourcesVpcConfig": None,
        "public access is not a boolean": {
            "endpointPublicAccess": "true",
            "publicAccessCidrs": ["0.0.0.0/0"],
        },
        "cidrs are not a list": {"endpointPublicAccess": True, "publicAccessCidrs": "0.0.0.0/0"},
        "a cidr is invalid": {
            "endpointPublicAccess": True,
            "publicAccessCidrs": ["203.0.113.0/24", "0.0.0.0/ 0"],
        },
    }
    for label, vpc_config in endpoint_cases.items():
        cluster: dict = {"name": "edge", "logging": all_logs}
        if vpc_config is not None:
            cluster["resourcesVpcConfig"] = vpc_config
        (result,) = check_cluster_endpoint_and_logging(cluster)
        assert result.status == "WARN", label
        assert "Could not determine public API endpoint exposure" in result.detail, label

    for logging in (None, {}, {"clusterLogging": "api,audit"}, {"clusterLogging": {}}):
        cluster = {"name": "edge", "logging": logging}
        cluster["resourcesVpcConfig"] = {"endpointPublicAccess": False}
        (result,) = check_cluster_endpoint_and_logging(cluster)
        assert result.status == "WARN", logging
        assert "Could not determine control plane logging" in result.detail, logging


def test_sec058_unrestricted_cidr_fails_even_alongside_invalid_entries() -> None:
    cluster = {
        "name": "edge",
        "resourcesVpcConfig": {
            "endpointPublicAccess": True,
            "publicAccessCidrs": ["not-a-cidr", "0.0.0.0/0"],
        },
        "logging": {
            "clusterLogging": [{"types": ["api", "audit", "authenticator"], "enabled": True}]
        },
    }

    (result,) = check_cluster_endpoint_and_logging(cluster)

    assert result.status == "FAIL"
    assert result.detail == (
        "Public API endpoint is unrestricted (publicAccessCidrs: 0.0.0.0/0). "
        "Control plane logging is enabled for api, audit, authenticator."
    )


def test_sec058_normalizes_cidrs_and_accepts_an_empty_allowlist() -> None:
    all_logs = {"clusterLogging": [{"types": ["api", "audit", "authenticator"], "enabled": True}]}

    def endpoint_detail(public_access_cidrs: list) -> str:
        cluster = {
            "name": "edge",
            "resourcesVpcConfig": {
                "endpointPublicAccess": True,
                "publicAccessCidrs": public_access_cidrs,
            },
            "logging": all_logs,
        }
        (result,) = check_cluster_endpoint_and_logging(cluster)
        assert result.status == "PASS", public_access_cidrs
        return result.detail.removesuffix(
            " Control plane logging is enabled for api, audit, authenticator."
        )

    assert endpoint_detail([" 203.0.113.9/24 ", "2001:db8::/32"]) == (
        "Public API endpoint is restricted to publicAccessCidrs: 203.0.113.0/24, 2001:db8::/32."
    )
    assert endpoint_detail([]) == ("Public API endpoint is restricted to publicAccessCidrs: none.")


def test_sec058_merges_log_types_across_setups_and_ignores_malformed_entries() -> None:
    def status_of(cluster_logging: list) -> str:
        cluster = {
            "name": "logs",
            "resourcesVpcConfig": {"endpointPublicAccess": False},
            "logging": {"clusterLogging": cluster_logging},
        }
        (result,) = check_cluster_endpoint_and_logging(cluster)
        return result.status

    assert (
        status_of(
            [
                {"types": ["audit"], "enabled": True},
                {"types": ["api", "authenticator", "controllerManager"], "enabled": True},
            ]
        )
        == "PASS"
    )
    assert (
        status_of(
            [
                {"types": ["api", "audit", "authenticator"], "enabled": True},
                "not-an-object",
                {"types": ["audit"], "enabled": "false"},
            ]
        )
        == "PASS"
    )

    assert status_of([{"types": ["api", "audit"], "enabled": True}]) == "WARN"
    assert status_of([{"types": ["audit", "authenticator"], "enabled": True}]) == "WARN"

    assert status_of([{"types": ["API", "Audit", 1], "enabled": True}]) == "FAIL"
    assert status_of([]) == "FAIL"


def test_sec058_sanitizes_cluster_name_in_resource_id() -> None:
    private = {"resourcesVpcConfig": {"endpointPublicAccess": False}}

    (result,) = check_cluster_endpoint_and_logging({"name": "prod/east\x1b[31m", **private})
    assert result.resource == "cluster/prod_east"

    (result,) = check_cluster_endpoint_and_logging(private)
    assert result.resource == "cluster/unknown-cluster"


def test_run_security_checks_runs_sec058_only_with_cluster_data() -> None:
    empty: dict = {"pods": [], "nodes": [], "namespaces": [], "cluster_role_bindings": []}
    assert run_security_checks(ClusterSnapshot(**empty)) == []

    snapshot = ClusterSnapshot(
        **empty,
        cluster={
            "name": "prod",
            "resourcesVpcConfig": {"endpointPublicAccess": False},
            "logging": {"clusterLogging": [{"types": ["audit"], "enabled": False}]},
        },
    )
    results = run_security_checks(snapshot)

    assert [(r.check_id, r.category, r.severity, r.status) for r in results] == [
        ("SEC-058", "security", "HIGH", "FAIL")
    ]
    for result in results:
        assert CHECK_DESCRIPTIONS[result.check_id][:2] == (result.category, result.severity)
