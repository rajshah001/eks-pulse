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
    check_pss_and_control_plane_posture,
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


# --- SEC-065: Namespace PSA + EKS control-plane logging & secrets encryption ---


def test_sec065_registered_in_check_descriptions() -> None:
    assert "SEC-065" in CHECK_DESCRIPTIONS
    category, severity, description = CHECK_DESCRIPTIONS["SEC-065"]
    assert category == "security"
    assert severity == "HIGH"
    assert "Pod Security Admission" in description


def test_sec065_namespace_psa_restricted_baseline_privileged_and_missing() -> None:
    namespaces = [
        {
            "metadata": {
                "name": "payments",
                "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
            }
        },
        {
            "metadata": {
                "name": "analytics",
                "labels": {"pod-security.kubernetes.io/enforce": "baseline"},
            }
        },
        {
            "metadata": {
                "name": "gpu-ops",
                "labels": {"pod-security.kubernetes.io/enforce": "privileged"},
                "annotations": {
                    "eks-pulse.io/psa-privileged-exemption": "GPU device plugin DaemonSet"
                },
            }
        },
        {
            "metadata": {
                "name": "unrestricted-app",
                "labels": {"pod-security.kubernetes.io/enforce": "privileged"},
            }
        },
        {"metadata": {"name": "legacy", "labels": {"env": "prod"}}},
        {
            "metadata": {
                "name": "typo-mode",
                "labels": {"pod-security.kubernetes.io/enforce": "RESTRICTED"},
            }
        },
    ]

    results = check_pss_and_control_plane_posture(namespaces)
    by_res = {r.resource: r for r in results}

    assert all(r.check_id == "SEC-065" and r.severity == "HIGH" for r in results)
    assert by_res["namespace/payments"].status == "PASS"
    assert by_res["namespace/analytics"].status == "PASS"
    assert "baseline" in by_res["namespace/analytics"].detail
    assert by_res["namespace/gpu-ops"].status == "PASS"
    assert "GPU device plugin DaemonSet" in by_res["namespace/gpu-ops"].detail

    assert by_res["namespace/unrestricted-app"].status == "FAIL"
    assert "kubectl label ns unrestricted-app" in by_res["namespace/unrestricted-app"].detail

    assert by_res["namespace/legacy"].status == "FAIL"
    assert "kubectl label ns legacy" in by_res["namespace/legacy"].detail

    assert by_res["namespace/typo-mode"].status == "FAIL"
    assert "invalid" in by_res["namespace/typo-mode"].detail.lower()


def test_sec065_excludes_system_namespaces_and_rejects_invalid_exemptions() -> None:
    namespaces = [
        {"metadata": {"name": "kube-system"}},
        {"metadata": {"name": "kube-public"}},
        {
            "metadata": {
                "name": "kube-node-lease",
                "labels": {"pod-security.kubernetes.io/enforce": "privileged"},
            }
        },
        {
            "metadata": {
                "name": "false-exempt",
                "labels": {"pod-security.kubernetes.io/enforce": "privileged"},
                "annotations": {"eks-pulse.io/psa-privileged-exemption": "false"},
            }
        },
        {
            "metadata": {
                "name": "blank-exempt",
                "labels": {"pod-security.kubernetes.io/enforce": "privileged"},
                "annotations": {"eks-pulse.io/psa-privileged-exemption": "   "},
            }
        },
        {
            "metadata": {
                "name": "missing-label-with-exempt",
                "annotations": {"eks-pulse.io/psa-privileged-exemption": "approved"},
            }
        },
        {
            "metadata": {
                "name": "\x1b[31mevil/ns\n",
                "labels": {},
            }
        },
    ]

    results = check_pss_and_control_plane_posture(namespaces)
    by_res = {r.resource: r for r in results}

    assert "namespace/kube-system" not in by_res
    assert "namespace/kube-public" not in by_res
    assert "namespace/kube-node-lease" not in by_res
    assert by_res["namespace/false-exempt"].status == "FAIL"
    assert by_res["namespace/blank-exempt"].status == "FAIL"
    assert by_res["namespace/missing-label-with-exempt"].status == "FAIL"
    assert by_res["namespace/evil_ns"].status == "FAIL"
    assert "\x1b" not in by_res["namespace/evil_ns"].detail
    assert "kubectl label ns evil_ns" in by_res["namespace/evil_ns"].detail


def test_sec065_cluster_logging_compliant_partial_disabled_and_missing() -> None:
    kms_arn = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    kms_cfg = [{"resources": ["secrets"], "provider": {"keyArn": kms_arn}}]

    # Split enabled blocks covering all three required log types -> PASS
    compliant_cluster = {
        "name": "prod-eks",
        "logging": {
            "clusterLogging": [
                {"types": ["api", "audit"], "enabled": True},
                {"types": ["authenticator"], "enabled": True},
                {"types": ["scheduler"], "enabled": False},
            ]
        },
        "encryptionConfig": kms_cfg,
    }
    compliant = {r.resource: r for r in check_pss_and_control_plane_posture([], compliant_cluster)}
    assert compliant["cluster/prod-eks/control-plane-logging"].status == "PASS"

    # Partial logging: audit enabled, api and authenticator disabled -> WARN
    audit_only_cluster = {
        "name": "partial-eks",
        "logging": {
            "clusterLogging": [
                {"types": ["audit"], "enabled": True},
                {"types": ["api", "authenticator"], "enabled": False},
            ]
        },
        "encryptionConfig": kms_cfg,
    }
    audit_only = {
        r.resource: r for r in check_pss_and_control_plane_posture([], audit_only_cluster)
    }
    warn_res = audit_only["cluster/partial-eks/control-plane-logging"]
    assert warn_res.status == "WARN"
    assert "api, authenticator" in warn_res.detail
    assert "aws eks update-cluster-config --name partial-eks" in warn_res.detail
    assert "enabled_cluster_log_types" in warn_res.detail

    # Partial logging missing audit (api + authenticator enabled) -> FAIL
    no_audit_cluster = {
        "name": "no-audit-eks",
        "logging": {
            "clusterLogging": [
                {"types": ["api", "authenticator"], "enabled": True},
                {"types": ["audit"], "enabled": False},
            ]
        },
        "encryptionConfig": kms_cfg,
    }
    no_audit = {r.resource: r for r in check_pss_and_control_plane_posture([], no_audit_cluster)}
    assert no_audit["cluster/no-audit-eks/control-plane-logging"].status == "FAIL"
    assert "audit" in no_audit["cluster/no-audit-eks/control-plane-logging"].detail

    # Missing logging block -> FAIL
    missing_logging = {
        r.resource: r for r in check_pss_and_control_plane_posture([], {"name": "bare-eks"})
    }
    assert missing_logging["cluster/bare-eks/control-plane-logging"].status == "FAIL"

    # Non-boolean enabled ("true") and conflicting entries -> fail closed
    malformed_cluster = {
        "name": "malformed-eks",
        "logging": {
            "clusterLogging": [
                {"types": ["api", "audit", "authenticator"], "enabled": "true"},
            ]
        },
    }
    malformed = {r.resource: r for r in check_pss_and_control_plane_posture([], malformed_cluster)}
    assert malformed["cluster/malformed-eks/control-plane-logging"].status == "FAIL"

    conflicting_cluster = {
        "name": "conflict-eks",
        "logging": {
            "clusterLogging": [
                {"types": ["api", "audit", "authenticator"], "enabled": True},
                {"types": ["audit"], "enabled": False},
            ]
        },
    }
    conflicting = {
        r.resource: r for r in check_pss_and_control_plane_posture([], conflicting_cluster)
    }
    assert conflicting["cluster/conflict-eks/control-plane-logging"].status == "FAIL"


def test_sec065_cluster_secrets_encryption_compliant_and_failures() -> None:
    valid_logging = {
        "clusterLogging": [{"types": ["api", "audit", "authenticator"], "enabled": True}]
    }

    # GovCloud key ARN in second entry -> PASS
    gov_cluster = {
        "name": "gov-eks",
        "logging": valid_logging,
        "encryptionConfig": [
            {"resources": ["configmaps"], "provider": {"keyArn": "not-used"}},
            {
                "resources": ["secrets"],
                "provider": {
                    "keyArn": (
                        "arn:aws-us-gov:kms:us-gov-west-1:111122223333:"
                        "key/mrk-0123456789abcdef0123456789abcdef"
                    )
                },
            },
        ],
    }
    gov_res = {r.resource: r for r in check_pss_and_control_plane_posture([], gov_cluster)}
    assert gov_res["cluster/gov-eks/secrets-encryption"].status == "PASS"

    # Absent encryptionConfig -> FAIL with remediation
    no_enc = {
        r.resource: r
        for r in check_pss_and_control_plane_posture(
            [], {"name": "unencrypted-eks", "logging": valid_logging}
        )
    }
    fail_res = no_enc["cluster/unencrypted-eks/secrets-encryption"]
    assert fail_res.status == "FAIL"
    assert "aws eks associate-encryption-config --cluster-name unencrypted-eks" in fail_res.detail
    assert "encryption_config" in fail_res.detail

    # Non-secrets resource only -> FAIL
    kms_arn = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    wrong_resource = {
        r.resource: r
        for r in check_pss_and_control_plane_posture(
            [],
            {
                "name": "wrong-res-eks",
                "logging": valid_logging,
                "encryptionConfig": [
                    {
                        "resources": ["configmaps"],
                        "provider": {"keyArn": kms_arn},
                    }
                ],
            },
        )
    }
    assert wrong_resource["cluster/wrong-res-eks/secrets-encryption"].status == "FAIL"

    # Secrets resource with invalid keyArn -> FAIL
    bad_arn = {
        r.resource: r
        for r in check_pss_and_control_plane_posture(
            [],
            {
                "name": "\x1b[31mbad/cluster",
                "logging": valid_logging,
                "encryptionConfig": [
                    {"resources": ["secrets"], "provider": {"keyArn": "not-a-kms-arn"}}
                ],
            },
        )
    }
    bad_arn_res = bad_arn["cluster/bad_cluster/secrets-encryption"]
    assert bad_arn_res.status == "FAIL"
    assert "provider.keyArn" in bad_arn_res.detail
    assert "\x1b" not in bad_arn_res.detail
    assert "--cluster-name bad_cluster" in bad_arn_res.detail
