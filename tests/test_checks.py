"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

import pytest

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_allow_privilege_escalation,
    check_aws_auth_system_masters,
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


# --- SEC-043: aws-auth ConfigMap mapping IAM principals to system:masters ---

_ADMIN_ARN = "arn:aws:iam::111122223333:user/platform-admin"
_ADMIN_RES = "kube-system/aws-auth/mapUsers/arn:aws:iam::111122223333:user_platform-admin"


def _aws_auth(**data: str) -> dict:
    return {"metadata": {"name": "aws-auth", "namespace": "kube-system"}, "data": data}


def test_sec043_flags_system_masters_in_mapusers_and_maproles() -> None:
    configmap = _aws_auth(
        mapUsers=(
            "|-\n"
            "  - userarn: arn:aws:iam::111122223333:user/platform-admin\n"
            "    username: platform-admin\n"
            "    groups:\n"
            "      - system:masters\n"
            "  - userarn: arn:aws:iam::111122223333:user/deploy-readonly\n"
            "    username: deploy-readonly\n"
            "    groups:\n"
            "      - system:basic-user\n"
            "      - system:discovery\n"
        ),
        mapRoles=(
            "|-\n"
            "  - rolearn: arn:aws:iam::444455556666:role/eks-node-role\n"
            "    username: system:node:{{EC2PrivateDNSName}}\n"
            "    groups:\n"
            "      - system:bootstrappers\n"
            "      - system:nodes\n"
            "  - rolearn: arn:aws:iam::111122223333:role/cluster-admin-role\n"
            "    username: cluster-admin-role\n"
            "    groups:\n"
            "      - system:masters\n"
        ),
    )
    results = check_aws_auth_system_masters(configmap)
    by_res = {r.resource: r for r in results}

    assert len(results) == 4
    assert {res: r.status for res, r in by_res.items()} == {
        _ADMIN_RES: "FAIL",
        "kube-system/aws-auth/mapRoles/arn:aws:iam::111122223333:role_cluster-admin-role": ("FAIL"),
        "kube-system/aws-auth/mapUsers/arn:aws:iam::111122223333:user_deploy-readonly": "PASS",
        "kube-system/aws-auth/mapRoles/arn:aws:iam::444455556666:role_eks-node-role": "PASS",
    }
    assert by_res[_ADMIN_RES].severity == "HIGH"
    assert by_res[_ADMIN_RES].check_id == "SEC-043"
    assert by_res[_ADMIN_RES].category == "security"
    assert "system:masters" in by_res[_ADMIN_RES].detail


@pytest.mark.parametrize(
    "block",
    [
        pytest.param(
            "|-\n  - groups:\n      - system:masters\n"
            "    userarn: arn:aws:iam::111122223333:user/platform-admin\n"
            "    username: platform-admin\n",
            id="groups-key-before-userarn",
        ),
        pytest.param(
            "|-\n  - userarn: 'arn:aws:iam::111122223333:user/platform-admin'\n"
            '    groups: ["system:masters", system:basic-user]\n',
            id="quoted-scalar-and-inline-list",
        ),
        pytest.param(
            "|-\r\n  - userarn: arn:aws:iam::111122223333:user/platform-admin\r\n"
            "    groups: [\r\n      system:masters,  # cluster admin\r\n"
            "      system:basic-user\r\n    ]\r\n",
            id="multiline-list-crlf-and-comment",
        ),
        pytest.param(
            "|-\n  -\n    userarn: arn:aws:iam::111122223333:user/platform-admin\n"
            "    groups:\n    - system:masters\n",
            id="bare-dash-and-list-at-key-indent",
        ),
    ],
)
def test_sec043_detects_system_masters_across_yaml_styles(block: str) -> None:
    (results,) = check_aws_auth_system_masters(_aws_auth(mapUsers=block))
    assert results.status == "FAIL"
    assert results.resource == _ADMIN_RES


def test_sec043_passes_principal_mapped_only_to_other_groups() -> None:
    configmap = _aws_auth(
        mapUsers=(
            "|-\n  - userarn: arn:aws:iam::111122223333:user/platform-admin\n"
            "    groups: [\"system:basic-user\", 'system:discovery']\n"
        )
    )
    (results,) = check_aws_auth_system_masters(configmap)
    assert results.status == "PASS"
    assert results.resource == _ADMIN_RES


def test_sec043_missing_configmap_or_empty_mappings_is_skipped() -> None:
    assert check_aws_auth_system_masters(None) == []
    assert check_aws_auth_system_masters({}) == []
    assert check_aws_auth_system_masters({"data": {"mapUsers": "", "mapRoles": None}}) == []


@pytest.mark.parametrize(
    "block",
    [
        pytest.param(
            "|-\n  - userarn: arn:aws:iam::111122223333:user/platform-admin\n"
            '    groups: ["system:\\x6dasters"]\n',
            id="escaped-group-name",
        ),
        pytest.param(
            "|-\n  [{userarn: arn:aws:iam::111122223333:user/platform-admin, "
            "groups: [system:basic-user]}]\n",
            id="toplevel-flow-list",
        ),
    ],
)
def test_sec043_warns_on_content_it_cannot_parse(block: str) -> None:
    results = check_aws_auth_system_masters(_aws_auth(mapUsers=block))
    warned = [r for r in results if r.status != "PASS"]
    assert [(r.status, r.resource) for r in warned] == [("WARN", "kube-system/aws-auth")]
    assert warned[0].severity == "HIGH"


@pytest.mark.parametrize(
    "block",
    [
        pytest.param(
            "|-\n  [{userarn: arn:aws:iam::111122223333:user/platform-admin, "
            "groups: [system:masters]}]\n",
            id="toplevel-flow-list",
        ),
        pytest.param(
            "|-\n  - {userarn: arn:aws:iam::111122223333:user/platform-admin, "
            "username: platform-admin, groups: [system:masters]}\n",
            id="flow-mapping-entry",
        ),
        pytest.param(
            "|-\n\t- userarn: arn:aws:iam::111122223333:user/platform-admin\n"
            "\t\tgroups:\n\t\t\t- system:masters\n",
            id="tab-indented",
        ),
    ],
)
def test_sec043_fails_unparseable_content_naming_system_masters(block: str) -> None:
    results = check_aws_auth_system_masters(_aws_auth(mapUsers=block))
    assert [(r.status, r.resource) for r in results if r.status != "PASS"] == [
        ("FAIL", "kube-system/aws-auth")
    ]
    assert "system:masters" in results[-1].detail


def test_sec043_keeps_parsed_finding_next_to_unparseable_content() -> None:
    configmap = _aws_auth(
        mapUsers=(
            "|-\n  - userarn: arn:aws:iam::111122223333:user/platform-admin\n"
            "    groups:\n      - system:masters\n"
            "  - userarn: arn:aws:iam::111122223333:user/deploy-readonly\n"
            '    groups:\n      - "unterminated\n'
        )
    )
    results = check_aws_auth_system_masters(configmap)
    assert sorted(r.status for r in results) == ["FAIL", "PASS", "WARN"]
    assert next(r for r in results if r.status == "FAIL").resource == _ADMIN_RES


def test_sec043_sanitizes_untrusted_principal_arn() -> None:
    arn = "arn:aws:iam::111122223333:user/\x1b[31mevil<script>[red]\x00x"
    configmap = _aws_auth(
        mapUsers=f'|-\n  - userarn: "{arn}"\n    groups:\n      - system:masters\n'
    )
    (results,) = check_aws_auth_system_masters(configmap)
    safe = "arn:aws:iam::111122223333:user_evil_script_red_x"
    assert results.resource == f"kube-system/aws-auth/mapUsers/{safe}"
    assert f"'{safe}'" in results.detail


def test_sec043_is_registered_and_run_with_the_other_security_checks() -> None:
    assert CHECK_DESCRIPTIONS["SEC-043"] == (
        "security",
        "HIGH",
        "aws-auth ConfigMap maps an IAM principal to system:masters",
    )
    snapshot = ClusterSnapshot(
        pods=[],
        nodes=[],
        namespaces=[],
        cluster_role_bindings=[],
        aws_auth=_aws_auth(
            mapUsers="|-\n  - userarn: arn:x\n    groups:\n      - system:masters\n"
        ),
    )
    results = run_security_checks(snapshot)
    assert [r.check_id for r in results] == ["SEC-043"]
