"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

from eks_pulse.checks import (
    Result,
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_default_service_account,
    check_host_namespaces,
    check_karpenter_node_config,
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


def _ec2_node_class(
    name: str = "general",
    spec: dict | None = None,
    api_version: str = "karpenter.k8s.aws/v1",
) -> dict:
    return {
        "apiVersion": api_version,
        "kind": "EC2NodeClass",
        "metadata": {"name": name},
        "spec": spec if spec is not None else {},
    }


def _node_pool(name: str = "general", spec: dict | None = None) -> dict:
    return {
        "apiVersion": "karpenter.sh/v1",
        "kind": "NodePool",
        "metadata": {"name": name},
        "spec": spec if spec is not None else {},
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


# --- SEC-060: Karpenter EC2NodeClass / NodePool node launch configuration ---


def _sec060_one(node_class: dict | None = None, node_pool: dict | None = None) -> Result:
    results = check_karpenter_node_config(
        [node_class] if node_class is not None else None,
        [node_pool] if node_pool is not None else None,
    )
    assert len(results) == 1
    return results[0]


def test_sec060_hardened_ec2nodeclass_and_nodepool_pass() -> None:
    node_class = _ec2_node_class(
        "general",
        spec={
            "metadataOptions": {"httpTokens": "required", "httpPutResponseHopLimit": 1},
            "blockDeviceMappings": [
                {"deviceName": "/dev/xvda", "ebs": {"encrypted": True, "volumeType": "gp3"}},
                {"deviceName": "/dev/xvdb", "ebs": {"encrypted": True}},
            ],
        },
    )
    node_pool = _node_pool(
        "general",
        spec={
            "template": {"spec": {"expireAfter": "720h"}},
            "disruption": {"budgets": [{"nodes": "25%", "reasons": ["Drifted"]}]},
        },
    )
    results = check_karpenter_node_config([node_class], [node_pool])

    assert [(r.check_id, r.resource) for r in results] == [
        ("SEC-060", "ec2nodeclass/general"),
        ("SEC-060", "nodepool/general"),
    ]
    for result in results:
        assert result.category == "security"
        assert result.severity == "HIGH"
        assert result.status == "PASS"
    assert "ebs.encrypted" not in results[0].detail
    assert "expireAfter is 720h" in results[1].detail


def test_sec060_unset_fields_use_secure_karpenter_defaults() -> None:
    node_class = _sec060_one(node_class=_ec2_node_class("minimal"))
    assert node_class.status == "PASS"

    node_pool = _sec060_one(node_pool=_node_pool("minimal"))
    assert node_pool.status == "PASS"
    assert "expireAfter defaults to 720h" in node_pool.detail


def test_sec060_ec2nodeclass_insecure_settings_fail() -> None:
    cases = {
        "tokens-optional": ({"metadataOptions": {"httpTokens": "optional"}}, "httpTokens=optional"),
        "tokens-cased": ({"metadataOptions": {"httpTokens": " Optional "}}, "httpTokens=Optional"),
        "tokens-wrong-type": ({"metadataOptions": {"httpTokens": True}}, "httpTokens=invalid"),
        "tokens-empty": ({"metadataOptions": {"httpTokens": ""}}, "httpTokens=invalid"),
        "hop-limit": (
            {"metadataOptions": {"httpPutResponseHopLimit": 2}},
            "httpPutResponseHopLimit=2",
        ),
        "hop-limit-bool": (
            {"metadataOptions": {"httpPutResponseHopLimit": True}},
            "not an integer",
        ),
        "hop-limit-string": (
            {"metadataOptions": {"httpPutResponseHopLimit": "1"}},
            "not an integer",
        ),
        "unencrypted-false": (
            {"blockDeviceMappings": [{"deviceName": "/dev/xvda", "ebs": {"encrypted": False}}]},
            "dev_xvda",
        ),
        "unencrypted-unset": (
            {"blockDeviceMappings": [{"deviceName": "/dev/xvda", "ebs": {"volumeType": "gp3"}}]},
            "dev_xvda",
        ),
        "unencrypted-empty-ebs": (
            {"blockDeviceMappings": [{"deviceName": "/dev/xvda", "ebs": {}}]},
            "dev_xvda",
        ),
    }
    for label, (spec, needle) in cases.items():
        result = _sec060_one(node_class=_ec2_node_class(label, spec=spec))
        assert result.status == "FAIL", label
        assert needle in result.detail, label

    assert (
        "httpPutResponseHopLimit"
        not in _sec060_one(
            node_class=_ec2_node_class(
                spec={"metadataOptions": {"httpTokens": "optional", "httpPutResponseHopLimit": 1}}
            )
        ).detail
    )


def test_sec060_lists_every_failed_control_in_one_result() -> None:
    node_class = _ec2_node_class(
        spec={
            "metadataOptions": {"httpTokens": "optional", "httpPutResponseHopLimit": 64},
            "blockDeviceMappings": [
                {"deviceName": "/dev/xvda", "ebs": {"encrypted": False}},
                {"deviceName": "/dev/xvdb", "ebs": {}},
                {"deviceName": "/dev/xvdc", "ebs": {"encrypted": True}},
            ],
        },
    )
    result = _sec060_one(node_class=node_class)

    assert result.status == "FAIL"
    # Short enough to survive the table renderer's 160-character detail truncation.
    assert result.detail == (
        "httpTokens=optional (IMDSv2 not required); "
        "httpPutResponseHopLimit=64 (exceeds 1); "
        "EBS volume(s) without ebs.encrypted: true: dev_xvda, dev_xvdb."
    )
    assert len(result.detail) <= 160


def test_sec060_ignores_block_device_mappings_without_ebs() -> None:
    no_volumes = _sec060_one(
        node_class=_ec2_node_class(
            spec={"blockDeviceMappings": [{"deviceName": "/dev/xvdb"}, "not-a-mapping", {}]}
        )
    )
    assert no_volumes.status == "PASS"

    mixed = _sec060_one(
        node_class=_ec2_node_class(
            spec={
                "blockDeviceMappings": [
                    {"deviceName": "/dev/xvda", "ebs": {"encrypted": True}},
                    {"deviceName": "/dev/xvdb"},
                    {"ebs": {}},
                ]
            }
        )
    )
    assert mixed.status == "FAIL"
    assert mixed.detail == "EBS volume(s) without ebs.encrypted: true: device-2."


def test_sec060_unspecified_hop_limit_defaults_by_api_version() -> None:
    v1 = _sec060_one(node_class=_ec2_node_class("current", api_version="karpenter.k8s.aws/v1"))
    assert v1.status == "PASS"

    v1beta1 = _sec060_one(
        node_class=_ec2_node_class("legacy", api_version="karpenter.k8s.aws/v1beta1")
    )
    assert v1beta1.status == "FAIL"
    assert v1beta1.detail == "httpPutResponseHopLimit is unset (v1beta1 default 2 exceeds 1)."


def test_sec060_metadata_options_pass_when_secure() -> None:
    secure = [
        {"httpTokens": "Required"},
        {"httpTokens": None},
        {"httpPutResponseHopLimit": 0},
        {"httpTokens": "required", "httpPutResponseHopLimit": 1},
    ]
    for metadata_options in secure:
        result = _sec060_one(node_class=_ec2_node_class(spec={"metadataOptions": metadata_options}))
        assert result.status == "PASS", metadata_options


def test_sec060_custom_ami_family_without_mappings_warns() -> None:
    custom = _sec060_one(node_class=_ec2_node_class("custom", spec={"amiFamily": "Custom"}))
    assert custom.status == "WARN"
    assert "Custom" in custom.detail

    built_in = _sec060_one(node_class=_ec2_node_class("al2023", spec={"amiFamily": "AL2023"}))
    assert built_in.status == "PASS"

    pinned = _sec060_one(
        node_class=_ec2_node_class(
            "custom",
            spec={
                "amiFamily": "Custom",
                "blockDeviceMappings": [{"deviceName": "/dev/xvda", "ebs": {"encrypted": True}}],
            },
        )
    )
    assert pinned.status == "PASS"


def test_sec060_failure_outranks_warning() -> None:
    result = _sec060_one(
        node_class=_ec2_node_class(
            spec={"amiFamily": "Custom", "metadataOptions": {"httpTokens": "optional"}}
        )
    )
    assert result.status == "FAIL"
    assert "Custom" not in result.detail


def test_sec060_nodepool_expire_after_empty_or_never_fails() -> None:
    template_cases = {
        "never": ({"expireAfter": "Never"}, "spec.template.spec.expireAfter=Never"),
        "never-lowercase": ({"expireAfter": "never"}, "spec.template.spec.expireAfter=never"),
        "empty": ({"expireAfter": ""}, "spec.template.spec.expireAfter is empty"),
        "whitespace": ({"expireAfter": "  "}, "spec.template.spec.expireAfter is empty"),
        "wrong-type": ({"expireAfter": 0}, "spec.template.spec.expireAfter is not a string"),
    }
    for label, (template_spec, needle) in template_cases.items():
        result = _sec060_one(
            node_pool=_node_pool(label, spec={"template": {"spec": template_spec}})
        )
        assert result.status == "FAIL", label
        assert needle in result.detail, label

    # v1beta1 NodePools kept expireAfter under spec.disruption
    legacy = _sec060_one(
        node_pool=_node_pool("legacy", spec={"disruption": {"expireAfter": "Never"}})
    )
    assert legacy.status == "FAIL"
    assert "spec.disruption.expireAfter=Never" in legacy.detail

    # Both locations are assessed when both are present; the v1 value is the one reported.
    both_valid = _sec060_one(
        node_pool=_node_pool(
            "both",
            spec={
                "template": {"spec": {"expireAfter": "720h"}},
                "disruption": {"expireAfter": "336h"},
            },
        )
    )
    assert both_valid.status == "PASS"
    assert "expireAfter is 720h" in both_valid.detail

    both_conflicting = _sec060_one(
        node_pool=_node_pool(
            "conflicting",
            spec={
                "template": {"spec": {"expireAfter": "720h"}},
                "disruption": {"expireAfter": "Never"},
            },
        )
    )
    assert both_conflicting.status == "FAIL"
    assert "spec.disruption.expireAfter=Never" in both_conflicting.detail

    finite = _sec060_one(
        node_pool=_node_pool("finite", spec={"template": {"spec": {"expireAfter": "336h"}}})
    )
    assert finite.status == "PASS"
    assert "expireAfter is 336h" in finite.detail


def test_sec060_budget_that_blocks_drifted_disruption_fails() -> None:
    def pool_with(budgets: list[dict]) -> dict:
        return _node_pool("pooled", spec={"disruption": {"budgets": budgets}})

    blocking = [
        [{"nodes": "0"}],
        [{"nodes": "0%"}],
        [{"nodes": "00%"}],
        [{"nodes": "0", "reasons": ["Drifted", "Underutilized"]}],
        [{"nodes": "0", "reasons": []}],
        [{"nodes": 0}],
        [{"nodes": "10%"}, {"nodes": "0%", "reasons": ["drifted"]}],
    ]
    for budgets in blocking:
        result = _sec060_one(node_pool=pool_with(budgets))
        assert result.status == "FAIL", budgets
        assert "Drifted" in result.detail, budgets

    allowed = [
        [{"nodes": "25%"}],
        [{"nodes": "5"}],
        [{"nodes": "100%"}],
        [{"nodes": True}],
        [{"nodes": "abc"}],
        [{}],
        [{"nodes": "0", "schedule": "@daily", "duration": "10m"}],
        [{"nodes": "0", "duration": "10m"}],
        [{"nodes": "0", "reasons": ["Underutilized"]}],
        [{"nodes": "0", "reasons": ["Empty"]}],
        [None, "not-a-budget"],
    ]
    for budgets in allowed:
        assert _sec060_one(node_pool=pool_with(budgets)).status == "PASS", budgets


def test_sec060_tolerates_malformed_manifests() -> None:
    results = check_karpenter_node_config(
        [
            _ec2_node_class(
                None,
                spec={"blockDeviceMappings": "not-a-list", "metadataOptions": "not-a-dict"},
            )
        ],
        [{"spec": {"disruption": {"budgets": {"nodes": "0"}}}}],
    )

    # Missing names fall back to placeholders; wrongly typed fields count as unset.
    assert [(r.resource, r.status) for r in results] == [
        ("ec2nodeclass/unknown-ec2nodeclass", "PASS"),
        ("nodepool/unknown-nodepool", "PASS"),
    ]


def test_sec060_no_karpenter_resources_yields_no_results() -> None:
    node_class = _ec2_node_class("general", spec={"metadataOptions": {"httpTokens": "optional"}})
    node_pool = _node_pool("general", spec={"template": {"spec": {"expireAfter": "Never"}}})

    assert check_karpenter_node_config(None, None) == []
    assert check_karpenter_node_config([], []) == []
    assert [r.resource for r in check_karpenter_node_config([node_class], [])] == [
        "ec2nodeclass/general"
    ]
    assert [r.resource for r in check_karpenter_node_config(None, [node_pool])] == [
        "nodepool/general"
    ]


def test_sec060_sanitizes_untrusted_names_and_values() -> None:
    node_class = _ec2_node_class(
        "\x1b[31mevil/node\x00class\n<script>",
        spec={
            "metadataOptions": {"httpTokens": "\x1b[32moptional\n"},
            "blockDeviceMappings": [{"deviceName": "/dev/xvda\n", "ebs": {}}],
        },
    )
    node_pool = _node_pool(
        "pool\x1b[31m",
        spec={
            "template": {"spec": {"expireAfter": "\x1b[31mNever\t"}},
            "disruption": {"budgets": [{"nodes": "\x1b[31m0%\n"}]},
        },
    )
    results = check_karpenter_node_config([node_class], [node_pool])

    assert results[0].resource == "ec2nodeclass/evil_node_class_script"
    assert results[1].resource == "nodepool/pool"
    for result in results:
        assert result.status == "FAIL"
        assert "\x1b" not in result.detail
        assert "\n" not in result.detail
        assert "\t" not in result.detail
    assert "httpTokens=optional" in results[0].detail
    assert "dev_xvda" in results[0].detail
    assert "expireAfter=Never" in results[1].detail
    assert "nodes: 0%" in results[1].detail


def test_run_security_checks_evaluates_sec060_from_snapshot() -> None:
    empty = run_security_checks(
        ClusterSnapshot(pods=[], nodes=[], namespaces=[], cluster_role_bindings=[])
    )
    assert [r for r in empty if r.check_id == "SEC-060"] == []

    snapshot = ClusterSnapshot(
        pods=[],
        nodes=[],
        namespaces=[],
        cluster_role_bindings=[],
        ec2_node_classes=[_ec2_node_class("general")],
        node_pools=[_node_pool("general", spec={"template": {"spec": {"expireAfter": "Never"}}})],
    )
    results = run_security_checks(snapshot)
    sec060 = {r.resource: r.status for r in results if r.check_id == "SEC-060"}
    assert sec060 == {"ec2nodeclass/general": "PASS", "nodepool/general": "FAIL"}
