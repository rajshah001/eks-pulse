"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

from eks_pulse.checks import (
    check_allow_privilege_escalation,
    check_broad_subject_bindings,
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


# --- SEC-022: ClusterRoleBinding to broad (authenticated/unauthenticated/anonymous) subjects ---


def _crb(name: str, role: str | None, subjects: list[object] | None) -> dict:
    binding: dict = {"metadata": {"name": name}}
    if role is not None:
        binding["roleRef"] = {"kind": "ClusterRole", "name": role}
    if subjects is not None:
        binding["subjects"] = subjects
    return binding


def test_sec022_eks_defaults_pass() -> None:
    cases = [
        ("system:basic-user", [("Group", "system:authenticated")]),
        ("system:discovery", [("Group", "system:authenticated")]),
        (
            "system:public-info-viewer",
            [("Group", "system:authenticated"), ("Group", "system:unauthenticated")],
        ),
    ]
    bindings = [
        _crb(role, role, [{"kind": kind, "name": name} for kind, name in subjects])
        for role, subjects in cases
    ]

    results = check_broad_subject_bindings(bindings)

    assert [(r.check_id, r.status, r.severity) for r in results] == [
        ("SEC-022", "PASS", "HIGH")
    ] * len(cases)
    assert [r.resource for r in results] == [f"clusterrolebinding/{role}" for role, _ in cases]
    assert [r.detail for r in results] == [
        "ClusterRoleBinding grants EKS default role 'system:basic-user' to broad "
        "subject(s): Group:system:authenticated.",
        "ClusterRoleBinding grants EKS default role 'system:discovery' to broad "
        "subject(s): Group:system:authenticated.",
        "ClusterRoleBinding grants EKS default role 'system:public-info-viewer' to broad "
        "subject(s): Group:system:authenticated, Group:system:unauthenticated.",
    ]


def test_sec022_other_roles_to_broad_subjects_fail() -> None:
    # (binding, role, subject kind, subject name, severity)
    cases = [
        ("everyone-admin", "cluster-admin", "Group", "system:authenticated", "CRITICAL"),
        # Roles that resemble an EKS default but are not one.
        ("node-for-all", "system:node", "Group", "system:authenticated", "HIGH"),
        ("extends-default", "system:basic-user-admin", "Group", "system:authenticated", "HIGH"),
        ("unprefixed-viewer", "public-info-viewer", "User", "system:anonymous", "HIGH"),
        ("unauthenticated-edit", "edit", "Group", "system:unauthenticated", "HIGH"),
    ]
    bindings = [
        _crb(name, role, [{"kind": kind, "name": subject}])
        for name, role, kind, subject, _ in cases
    ]

    results = check_broad_subject_bindings(bindings)

    assert [(r.check_id, r.category) for r in results] == [("SEC-022", "security")] * len(cases)
    assert [(r.status, r.severity) for r in results] == [("FAIL", sev) for *_, sev in cases]
    assert [r.detail for r in results] == [
        f"ClusterRoleBinding grants '{role}' to broad subject(s): {kind}:{subject}."
        for _, role, kind, subject, _ in cases
    ]


def test_sec022_bindings_without_broad_subjects_are_untouched() -> None:
    bindings = [
        _crb("dev-readonly", "view", [{"kind": "User", "name": "alice"}]),
        _crb("dev-admin-bad", "cluster-admin", [{"kind": "Group", "name": "developers"}]),
        _crb("cluster-admin", "cluster-admin", [{"kind": "Group", "name": "system:masters"}]),
        # A ServiceAccount that merely shares the name is a different principal.
        _crb(
            "sa-named-authenticated",
            "cluster-admin",
            [
                {
                    "kind": "ServiceAccount",
                    "name": "system:authenticated",
                    "namespace": "kube-system",
                }
            ],
        ),
        _crb("no-subjects", "cluster-admin", None),
    ]
    assert check_broad_subject_bindings(bindings) == []


def test_sec022_missing_roleref_passes_and_only_broad_subjects_are_reported() -> None:
    bindings = [
        {
            "metadata": {"name": "no-roleref"},
            "subjects": [{"kind": "Group", "name": "system:authenticated"}],
        },
        {
            "metadata": {"name": "unparseable-roleref"},
            "roleRef": {"kind": "ClusterRole", "name": ["cluster-admin"]},
            "subjects": [{"kind": "Group", "name": "system:authenticated"}],
        },
        _crb(
            "mixed",
            "edit",
            [
                "not-a-subject",
                {"kind": "User", "name": "alice"},
                {"kind": "Group", "name": "system:authenticated"},
            ],
        ),
    ]
    by_res = {r.resource: r for r in check_broad_subject_bindings(bindings)}

    for name in ("no-roleref", "unparseable-roleref"):
        malformed = by_res[f"clusterrolebinding/{name}"]
        assert (malformed.status, malformed.severity) == ("PASS", "HIGH")
        assert "Group:system:authenticated" in malformed.detail

    mixed = by_res["clusterrolebinding/mixed"]
    assert (mixed.status, mixed.severity) == ("FAIL", "HIGH")
    assert "Group:system:authenticated" in mixed.detail
    assert "alice" not in mixed.detail


def test_sec022_sanitizes_untrusted_binding_and_role_names() -> None:
    bindings = [
        _crb(
            "evil/<b>\n",
            "role\n\x1b[31m<img src=x onerror=alert(1)>",
            [{"kind": "Group", "name": "system:authenticated"}],
        )
    ]
    (result,) = check_broad_subject_bindings(bindings)
    assert result.status == "FAIL"
    assert result.resource == "clusterrolebinding/evil_b"
    assert result.detail == (
        "ClusterRoleBinding grants 'role_img_src_x_onerror_alert_1' to broad "
        "subject(s): Group:system:authenticated."
    )


def test_sec022_runs_as_part_of_security_checks() -> None:
    snapshot = ClusterSnapshot(
        pods=[],
        nodes=[],
        namespaces=[],
        cluster_role_bindings=[
            _crb(
                "everyone-admin",
                "cluster-admin",
                [{"kind": "Group", "name": "system:authenticated"}],
            ),
            _crb("dev-readonly", "view", [{"kind": "User", "name": "alice"}]),
        ],
    )
    sec022 = [r for r in run_security_checks(snapshot) if r.check_id == "SEC-022"]
    assert [(r.resource, r.status, r.severity) for r in sec022] == [
        ("clusterrolebinding/everyone-admin", "FAIL", "CRITICAL")
    ]
