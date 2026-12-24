"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_default_service_account,
    check_ec2nodeclass_ebs_encryption,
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


# --- SEC-043: Karpenter EC2NodeClass with unencrypted EBS block device mappings ---


def _ec2nodeclass(
    name: str,
    block_device_mappings: list[dict] | None = None,
    api_version: str | None = "karpenter.k8s.aws/v1",
) -> dict:
    nodeclass: dict = {"metadata": {"name": name}}
    if api_version is not None:
        nodeclass["apiVersion"] = api_version
    if block_device_mappings is not None:
        nodeclass["spec"] = {"blockDeviceMappings": block_device_mappings}
    return nodeclass


def test_sec043_single_high_finding_names_the_unencrypted_ec2nodeclass() -> None:
    nodeclasses = [
        _ec2nodeclass(
            "general-encrypted-clean",
            [{"deviceName": "/dev/xvda", "ebs": {"volumeSize": "50Gi", "encrypted": True}}],
        ),
        _ec2nodeclass(
            "legacy-unencrypted-fail",
            [{"deviceName": "/dev/xvda", "ebs": {"volumeSize": "100Gi", "encrypted": False}}],
        ),
    ]
    results = check_ec2nodeclass_ebs_encryption(nodeclasses)
    by_res = {r.resource: r for r in results}

    assert sorted(by_res) == [
        "ec2nodeclass/general-encrypted-clean",
        "ec2nodeclass/legacy-unencrypted-fail",
    ]
    assert by_res["ec2nodeclass/general-encrypted-clean"].status == "PASS"

    findings = [r for r in results if r.status != "PASS"]
    assert len(findings) == 1
    assert findings[0].resource == "ec2nodeclass/legacy-unencrypted-fail"
    assert findings[0].check_id == "SEC-043"
    assert findings[0].severity == "HIGH"
    assert findings[0].category == "security"
    assert "blockDeviceMappings[0]" in findings[0].detail


def test_sec043_fails_only_on_an_exact_false_in_any_api_version() -> None:
    nodeclasses = [
        _ec2nodeclass(
            "v1beta1-fail", [{"ebs": {"encrypted": False}}], api_version="karpenter.k8s.aws/v1beta1"
        ),
        _ec2nodeclass("v1-fail", [{"ebs": {"encrypted": False}}]),
        _ec2nodeclass("unversioned-fail", [{"ebs": {"encrypted": False}}], api_version=None),
        _ec2nodeclass("omitted", [{"ebs": {"volumeSize": "50Gi"}}]),
        _ec2nodeclass("true", [{"ebs": {"encrypted": True}}]),
        _ec2nodeclass("string-false", [{"ebs": {"encrypted": "false"}}]),
        _ec2nodeclass("zero", [{"ebs": {"encrypted": 0}}]),
        _ec2nodeclass("no-ebs", [{"deviceName": "/dev/xvda"}]),
        _ec2nodeclass("null-ebs", [{"ebs": None}]),
        _ec2nodeclass("no-mappings"),
    ]
    results = check_ec2nodeclass_ebs_encryption(nodeclasses)

    assert sorted(r.resource for r in results if r.status == "FAIL") == [
        "ec2nodeclass/unversioned-fail",
        "ec2nodeclass/v1-fail",
        "ec2nodeclass/v1beta1-fail",
    ]
    assert len(results) == len(nodeclasses)


def test_sec043_one_finding_per_ec2nodeclass_lists_each_unencrypted_mapping() -> None:
    nodeclasses = [
        _ec2nodeclass(
            "mixed",
            [
                {"ebs": {"encrypted": True}},
                {"ebs": {"encrypted": False}},
                {"ebs": {"encrypted": False}},
            ],
        )
    ]
    results = check_ec2nodeclass_ebs_encryption(nodeclasses)

    assert len(results) == 1
    assert results[0].status == "FAIL"
    assert "blockDeviceMappings[1]" in results[0].detail
    assert "blockDeviceMappings[2]" in results[0].detail
    assert "blockDeviceMappings[0]" not in results[0].detail


def test_sec043_emits_nothing_without_ec2nodeclasses_and_passes_bad_shapes() -> None:
    assert check_ec2nodeclass_ebs_encryption(None) == []
    assert check_ec2nodeclass_ebs_encryption([]) == []

    results = check_ec2nodeclass_ebs_encryption(
        [
            {"metadata": {}},
            {"metadata": {"name": "no-spec"}},
            {"metadata": {"name": "not-a-list"}, "spec": {"blockDeviceMappings": "x"}},
            {"metadata": {"name": "not-an-object"}, "spec": {"blockDeviceMappings": ["x"]}},
            {
                "metadata": {"name": "ebs-not-an-object"},
                "spec": {"blockDeviceMappings": [{"ebs": True}]},
            },
        ]
    )
    assert [(r.resource, r.status) for r in results] == [
        ("ec2nodeclass/unknown-ec2nodeclass", "PASS"),
        ("ec2nodeclass/no-spec", "PASS"),
        ("ec2nodeclass/not-a-list", "PASS"),
        ("ec2nodeclass/not-an-object", "PASS"),
        ("ec2nodeclass/ebs-not-an-object", "PASS"),
    ]


def test_sec043_registry_entry_matches_emitted_severity() -> None:
    category, severity, description = CHECK_DESCRIPTIONS["SEC-043"]
    assert category == "security"
    assert severity == "HIGH"
    assert "EC2NodeClass" in description

    results = check_ec2nodeclass_ebs_encryption(
        [
            _ec2nodeclass("fail", [{"ebs": {"encrypted": False}}]),
            _ec2nodeclass("clean", [{"ebs": {"encrypted": True}}]),
        ]
    )
    assert {r.severity for r in results} == {severity}
