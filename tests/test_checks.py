"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

import pytest

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_default_service_account,
    check_host_namespaces,
    check_karpenter_nodepool_security,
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


# --- SEC-064: Karpenter EC2NodeClass / NodePool security ---


def _ec2_node_class(name: str, spec: dict) -> dict:
    return {"metadata": {"name": name}, "spec": spec}


def _node_pool(name: str, spec: dict) -> dict:
    return {"metadata": {"name": name}, "spec": spec}


def _ebs_mapping(encrypted: bool | None = True) -> dict:
    ebs: dict = {"volumeType": "gp3", "volumeSize": "50Gi"}
    if encrypted is not None:
        ebs["encrypted"] = encrypted
    return {"deviceName": "/dev/xvda", "ebs": ebs}


_ENFORCED_IMDS = {"httpTokens": "required", "httpPutResponseHopLimit": 1}
_TOKENS_FAIL = "metadataOptions.httpTokens must be 'required' (got 'optional')"
_HOP_FAIL = "metadataOptions.httpPutResponseHopLimit must be 1 (got 2)"
_EBS_FAIL = "blockDeviceMappings[].ebs.encrypted must be true"


def test_sec064_ec2_node_class_pass_warn_fail() -> None:
    node_classes = [
        _ec2_node_class(
            "secure", {"metadataOptions": _ENFORCED_IMDS, "blockDeviceMappings": [_ebs_mapping()]}
        ),
        _ec2_node_class(
            "optional-tokens",
            {
                "metadataOptions": {"httpTokens": "optional", "httpPutResponseHopLimit": 1},
                "blockDeviceMappings": [_ebs_mapping()],
            },
        ),
        _ec2_node_class("unset-metadata-options", {"blockDeviceMappings": [_ebs_mapping()]}),
        _ec2_node_class(
            "wide-hop-limit",
            {
                "metadataOptions": {"httpTokens": "required", "httpPutResponseHopLimit": 2},
                "blockDeviceMappings": [_ebs_mapping()],
            },
        ),
        _ec2_node_class(
            "unencrypted-ebs",
            {
                "metadataOptions": _ENFORCED_IMDS,
                "blockDeviceMappings": [
                    _ebs_mapping(True),
                    _ebs_mapping(False),
                    _ebs_mapping(None),
                ],
            },
        ),
        _ec2_node_class("no-ebs-mapping", {"metadataOptions": _ENFORCED_IMDS}),
        _ec2_node_class(
            "instance-store-only",
            {
                "metadataOptions": _ENFORCED_IMDS,
                "blockDeviceMappings": [
                    {"deviceName": "/dev/nvme1n1", "virtualName": "ephemeral0"}
                ],
            },
        ),
    ]
    results = check_karpenter_nodepool_security(node_classes, None)
    by_res = {r.resource: r for r in results}

    assert [r.resource for r in results] == [
        f"ec2nodeclass/{nc['metadata']['name']}" for nc in node_classes
    ]
    assert by_res["ec2nodeclass/secure"].status == "PASS"
    assert by_res["ec2nodeclass/secure"].severity == "HIGH"
    assert by_res["ec2nodeclass/secure"].detail == (
        "EC2NodeClass enforces IMDSv2 (httpTokens=required) and sets ebs.encrypted=true "
        "on 1/1 EBS block device mappings."
    )

    assert by_res["ec2nodeclass/optional-tokens"].status == "FAIL"
    assert by_res["ec2nodeclass/optional-tokens"].detail == f"{_TOKENS_FAIL}."
    assert by_res["ec2nodeclass/unset-metadata-options"].status == "FAIL"
    assert by_res["ec2nodeclass/unset-metadata-options"].detail == (
        "metadataOptions.httpTokens must be 'required' (got unset)."
    )
    assert by_res["ec2nodeclass/wide-hop-limit"].status == "FAIL"
    assert by_res["ec2nodeclass/wide-hop-limit"].detail == f"{_HOP_FAIL}."

    assert by_res["ec2nodeclass/unencrypted-ebs"].status == "FAIL"
    assert by_res["ec2nodeclass/unencrypted-ebs"].detail == f"{_EBS_FAIL} (2/3 are not)."

    assert by_res["ec2nodeclass/no-ebs-mapping"].status == "WARN"
    assert by_res["ec2nodeclass/instance-store-only"].status == "WARN"


def test_sec064_lists_every_violation_in_one_detail() -> None:
    node_classes = [
        _ec2_node_class(
            "weak",
            {
                "metadataOptions": {"httpTokens": "optional", "httpPutResponseHopLimit": 3},
                "blockDeviceMappings": [_ebs_mapping(False)],
            },
        )
    ]
    (result,) = check_karpenter_nodepool_security(node_classes, None)
    assert result.status == "FAIL"
    assert result.detail == (
        f"metadataOptions.httpTokens must be 'required' (got 'optional'); "
        f"metadataOptions.httpPutResponseHopLimit must be 1 (got 3); {_EBS_FAIL} (1/1 are not)."
    )


def test_sec064_detail_fits_the_terminal_table_cell() -> None:
    # render_table cuts detail text at 160 characters, which would drop the remediation.
    tokens = {"httpTokens": "optional", "httpPutResponseHopLimit": 1}
    hop = {"httpTokens": "required", "httpPutResponseHopLimit": 2}
    ebs = [_ebs_mapping(False)]
    cases = {
        "tokens": {"metadataOptions": tokens, "blockDeviceMappings": [_ebs_mapping()]},
        "hop": {"metadataOptions": hop, "blockDeviceMappings": [_ebs_mapping()]},
        "ebs": {"metadataOptions": _ENFORCED_IMDS, "blockDeviceMappings": ebs},
        "tokens-hop": {
            "metadataOptions": {**hop, "httpTokens": "optional"},
            "blockDeviceMappings": [_ebs_mapping()],
        },
        "tokens-ebs": {"metadataOptions": tokens, "blockDeviceMappings": ebs},
        "hop-ebs": {"metadataOptions": hop, "blockDeviceMappings": ebs},
        "no-ebs": {"metadataOptions": _ENFORCED_IMDS},
    }
    results = {
        r.resource: r
        for r in check_karpenter_nodepool_security(
            [_ec2_node_class(name, spec) for name, spec in cases.items()], None
        )
    }

    assert results["ec2nodeclass/tokens"].detail == f"{_TOKENS_FAIL}."
    assert (
        results["ec2nodeclass/tokens-ebs"].detail == f"{_TOKENS_FAIL}; {_EBS_FAIL} (1/1 are not)."
    )
    for resource, result in results.items():
        assert result.detail == result.detail.rstrip()
        assert len(result.detail) <= 160, (resource, result.detail)
    assert results["ec2nodeclass/no-ebs"].detail == (
        "No EBS block device mappings are declared, so this EC2NodeClass does not "
        "enforce root volume encryption. Set ebs.encrypted=true on the root volume mapping."
    )


@pytest.mark.parametrize(
    ("hop_limit", "shown"),
    [("2", "'2'"), (1.5, "1.5"), (0, "0"), (True, "True"), ({"hop": 2}, "invalid")],
)
def test_sec064_fails_closed_on_non_conforming_hop_limit(hop_limit: object, shown: str) -> None:
    (result,) = check_karpenter_nodepool_security(
        [
            _ec2_node_class(
                "odd",
                {
                    "metadataOptions": {
                        "httpTokens": "required",
                        "httpPutResponseHopLimit": hop_limit,
                    },
                    "blockDeviceMappings": [_ebs_mapping()],
                },
            )
        ],
        None,
    )
    assert result.status == "FAIL"
    assert result.detail == f"metadataOptions.httpPutResponseHopLimit must be 1 (got {shown})."


def test_sec064_node_pool_limits_both_outcomes() -> None:
    node_pools = [
        _node_pool("bounded", {"limits": {"memory": "1000Gi", "cpu": "1000"}}),
        _node_pool("pod-density-only", {"limits": {"pods": "32"}}),
        _node_pool("no-limits", {"template": {}}),
        _node_pool("empty-limits", {"limits": {}}),
    ]
    results = check_karpenter_nodepool_security(None, node_pools)
    by_res = {r.resource: r for r in results}

    assert [r.resource for r in results] == [
        f"nodepool/{np['metadata']['name']}" for np in node_pools
    ]
    assert by_res["nodepool/bounded"].status == "PASS"
    assert (
        by_res["nodepool/bounded"].detail
        == "NodePool sets spec.limits, bounding autoscaling capacity."
    )
    assert by_res["nodepool/pod-density-only"].status == "PASS"
    assert by_res["nodepool/no-limits"].status == "FAIL"
    assert by_res["nodepool/no-limits"].detail == (
        "spec.limits is missing. Set spec.limits (for example cpu and memory) "
        "to bound autoscaling cost."
    )
    assert by_res["nodepool/empty-limits"].status == "FAIL"
    assert by_res["nodepool/empty-limits"].detail == (
        "spec.limits is empty. Set spec.limits (for example cpu and memory) "
        "to bound autoscaling cost."
    )


def test_sec064_sanitizes_untrusted_names_and_values() -> None:
    node_classes = [
        _ec2_node_class(
            "evil/node\n",
            {
                "metadataOptions": {"httpTokens": "[red]optional\x1b[0m"},
                "blockDeviceMappings": [_ebs_mapping()],
            },
        )
    ]
    (result,) = check_karpenter_nodepool_security(node_classes, None)
    assert result.resource == "ec2nodeclass/evil_node"
    assert result.detail == "metadataOptions.httpTokens must be 'required' (got 'red_optional')."


def test_sec064_absent_karpenter_resources_emit_no_results() -> None:
    assert check_karpenter_nodepool_security(None, None) == []
    assert check_karpenter_nodepool_security([], []) == []


def test_sec064_results_match_registered_severity() -> None:
    assert CHECK_DESCRIPTIONS["SEC-064"][:2] == ("security", "HIGH")
    snapshot = ClusterSnapshot(
        pods=[],
        nodes=[],
        namespaces=[],
        cluster_role_bindings=[],
        ec2_node_classes=[_ec2_node_class("default", {}), {"spec": {}}],
        node_pools=[_node_pool("general", {})],
    )
    sec064 = [r for r in run_security_checks(snapshot) if r.check_id == "SEC-064"]
    assert [(r.resource, r.status) for r in sec064] == [
        ("ec2nodeclass/default", "FAIL"),
        ("ec2nodeclass/unknown-ec2nodeclass", "FAIL"),
        ("nodepool/general", "FAIL"),
    ]
    assert all((r.category, r.severity) == CHECK_DESCRIPTIONS["SEC-064"][:2] for r in sec064)

    without_karpenter = ClusterSnapshot(pods=[], nodes=[], namespaces=[], cluster_role_bindings=[])
    assert [r for r in run_security_checks(without_karpenter) if r.check_id == "SEC-064"] == []
