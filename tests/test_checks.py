"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_default_service_account,
    check_host_namespaces,
    check_namespace_pod_security,
    check_network_policy_coverage,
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


# --- SEC-009: Ingress NetworkPolicy coverage ---


def _live_pod(
    name: str,
    namespace: str = "prod",
    labels: dict | None = None,
    phase: str = "Running",
) -> dict:
    metadata: dict = {"name": name, "namespace": namespace}
    if labels:
        metadata["labels"] = labels
    return {"metadata": metadata, "spec": {}, "status": {"phase": phase}}


def _network_policy(
    spec: dict | None = None,
    namespace: str = "prod",
    name: str = "policy",
) -> dict:
    return {
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec if spec is not None else {"podSelector": {}},
    }


def test_sec009_network_policy_coverage_both_outcomes() -> None:
    policies = [
        _network_policy(
            spec={"podSelector": {"matchLabels": {"app": "api"}}, "policyTypes": ["Ingress"]}
        ),
        _network_policy(namespace="staging", name="default-deny"),
    ]
    pods = [
        _live_pod("api-1", labels={"app": "api", "tier": "backend"}),
        _live_pod("other-value", labels={"app": "web"}),
        _live_pod("unlabelled"),
        _live_pod("worker", namespace="staging"),
        _live_pod("orphan", namespace="dev", labels={"app": "api"}),
    ]
    results = check_network_policy_coverage(pods, policies)
    by_res = {r.resource: r for r in results}

    assert len(results) == 5
    passed = by_res["prod/api-1"]
    assert passed.check_id == "SEC-009"
    assert passed.severity == "MEDIUM"
    assert passed.category == "security"
    assert passed.status == "PASS"
    assert passed.detail == "Pod is selected by 1 ingress NetworkPolicy."
    # An empty podSelector covers every pod in the policy's namespace.
    assert by_res["staging/worker"].status == "PASS"
    assert by_res["prod/other-value"].status == "FAIL"
    assert by_res["prod/unlabelled"].status == "FAIL"
    # A policy never covers pods outside its own namespace.
    assert by_res["dev/orphan"].status == "FAIL"
    assert by_res["dev/orphan"].detail == "Pod is not selected by any ingress NetworkPolicy."


def test_sec009_counts_every_selecting_policy() -> None:
    policies = [
        _network_policy(spec={"podSelector": {"matchLabels": {"app": "api"}}}, name="allow-api"),
        _network_policy(name="deny-all"),
    ]
    results = check_network_policy_coverage([_live_pod("api", labels={"app": "api"})], policies)
    assert results[0].status == "PASS"
    assert results[0].detail == "Pod is selected by 2 ingress NetworkPolicies."


def test_sec009_skipped_without_policies_and_for_terminal_pods() -> None:
    # No networkpolicies.json supplied: the check is skipped, never failed.
    assert check_network_policy_coverage([_live_pod("api")], None) == []

    # A supplied-but-empty policy list leaves every non-terminal pod uncovered.
    # Succeeded/Failed pods are terminal and are not evaluated at all.
    pods = [
        _live_pod("running"),
        _live_pod("pending", phase="Pending"),
        _live_pod("done", phase="Succeeded"),
        _live_pod("crashed", phase="Failed"),
    ]
    results = check_network_policy_coverage(pods, [])
    assert [(r.resource, r.status) for r in results] == [
        ("prod/running", "FAIL"),
        ("prod/pending", "FAIL"),
    ]


def test_sec009_counts_only_ingress_policies() -> None:
    pods = [_live_pod("api", labels={"app": "api"})]

    def _statuses(spec: dict) -> list[str]:
        policies = [_network_policy(spec=spec)]
        return [r.status for r in check_network_policy_coverage(pods, policies)]

    matching = {"matchLabels": {"app": "api"}}
    # An egress-only policy does not isolate ingress traffic.
    assert _statuses({"podSelector": matching, "policyTypes": ["Egress"]}) == ["FAIL"]
    assert _statuses({"podSelector": matching, "policyTypes": ["Ingress"]}) == ["PASS"]
    assert _statuses({"podSelector": matching, "policyTypes": ["Egress", "Ingress"]}) == ["PASS"]
    # policyTypes defaults to Ingress when omitted or empty, even with egress rules.
    assert _statuses({"podSelector": matching}) == ["PASS"]
    assert _statuses({"podSelector": matching, "policyTypes": []}) == ["PASS"]
    assert _statuses({"podSelector": matching, "egress": [{}]}) == ["PASS"]


def test_sec009_honours_match_labels_and_match_expressions() -> None:
    def _status(labels: dict | None, selector: dict) -> str:
        policies = [_network_policy(spec={"podSelector": selector})]
        results = check_network_policy_coverage([_live_pod("app", labels=labels)], policies)
        return results[0].status

    in_backend = {"key": "tier", "operator": "In", "values": ["backend", "api"]}
    not_in_legacy = {"key": "tier", "operator": "NotIn", "values": ["legacy"]}
    tier_exists = {"key": "tier", "operator": "Exists"}
    tier_absent = {"key": "tier", "operator": "DoesNotExist"}

    assert _status({"tier": "backend"}, {"matchExpressions": [in_backend]}) == "PASS"
    assert _status({"tier": "frontend"}, {"matchExpressions": [in_backend]}) == "FAIL"
    assert _status({"tier": "backend"}, {"matchExpressions": [not_in_legacy]}) == "PASS"
    # NotIn also matches pods that lack the key, as in Kubernetes label semantics.
    assert _status(None, {"matchExpressions": [not_in_legacy]}) == "PASS"
    assert _status({"tier": "legacy"}, {"matchExpressions": [not_in_legacy]}) == "FAIL"
    assert _status({"tier": "backend"}, {"matchExpressions": [tier_exists]}) == "PASS"
    assert _status(None, {"matchExpressions": [tier_exists]}) == "FAIL"
    assert _status(None, {"matchExpressions": [tier_absent]}) == "PASS"
    assert _status({"tier": "backend"}, {"matchExpressions": [tier_absent]}) == "FAIL"

    # Every matchLabels entry must match; matchLabels and matchExpressions are ANDed.
    two_labels = {"matchLabels": {"app": "api", "tier": "backend"}}
    assert _status({"app": "api", "tier": "backend", "extra": "ignored"}, two_labels) == "PASS"
    assert _status({"app": "api"}, two_labels) == "FAIL"

    combined = {"matchLabels": {"app": "api"}, "matchExpressions": [in_backend]}
    assert _status({"app": "api", "tier": "backend"}, combined) == "PASS"
    assert _status({"app": "api", "tier": "frontend"}, combined) == "FAIL"
    assert _status({"app": "web", "tier": "backend"}, combined) == "FAIL"


def test_sec009_malformed_policies_and_pods_never_grant_coverage_or_crash() -> None:
    def _status(pod: dict, spec: dict) -> str:
        policies = [_network_policy(spec=spec)]
        return check_network_policy_coverage([pod], policies)[0].status

    labelled = _live_pod("api", labels={"app": "api"})
    broken_selectors = [
        None,
        "app=api",
        ["app", "api"],
        {"matchLabels": "app=api"},
        {"matchLabels": {"app": None}},
        {"matchExpressions": "app in (api)"},
        {"matchExpressions": [["app", "In", ["api"]]]},
        {"matchExpressions": [{"key": ["app"], "operator": "In", "values": ["api"]}]},
        {"matchExpressions": [{"key": "app", "operator": ["In"], "values": ["api"]}]},
        {"matchExpressions": [{"key": "app", "operator": "Gt", "values": ["1"]}]},
        {"matchExpressions": [{"key": "app", "operator": "In", "values": "api"}]},
        {"matchExpressions": [{"key": "app", "operator": "In", "values": []}]},
        {"matchExpressions": [{"key": "app", "operator": "NotIn"}]},
        {"matchExpressions": [{"key": "app", "operator": "In", "values": [None]}]},
    ]
    for selector in broken_selectors:
        assert _status(labelled, {"podSelector": selector}) == "FAIL", selector

    for policy_types in ["Ingress", {"Ingress": True}, 0, True]:
        assert _status(labelled, {"podSelector": {}, "policyTypes": policy_types}) == "FAIL"

    # Pods with malformed labels or phase are still evaluated and never crash the check.
    string_labels = {"metadata": {"name": "p", "namespace": "prod", "labels": "app=api"}}
    list_valued_label = {"metadata": {"name": "p", "namespace": "prod", "labels": {"app": ["api"]}}}
    by_label = {"podSelector": {"matchLabels": {"app": "api"}}}
    assert _status(string_labels, by_label) == "FAIL"
    assert _status(list_valued_label, by_label) == "FAIL"
    unhashable_phase = {"metadata": {"name": "p", "namespace": "prod"}, "status": {"phase": []}}
    assert _status(unhashable_phase, {"podSelector": {}}) == "PASS"


def test_run_security_checks_registers_sec009_only_when_policies_are_supplied() -> None:
    assert CHECK_DESCRIPTIONS["SEC-009"][:2] == ("security", "MEDIUM")
    assert "ingress NetworkPolicy" in CHECK_DESCRIPTIONS["SEC-009"][2]

    def _snapshot(network_policies: list[dict] | None) -> ClusterSnapshot:
        return ClusterSnapshot(
            pods=[_live_pod("api", labels={"app": "api"})],
            nodes=[],
            namespaces=[],
            cluster_role_bindings=[],
            network_policies=network_policies,
        )

    def _sec009_statuses(snapshot: ClusterSnapshot) -> list[str]:
        return [r.status for r in run_security_checks(snapshot) if r.check_id == "SEC-009"]

    assert _sec009_statuses(_snapshot(None)) == []
    assert _sec009_statuses(_snapshot([])) == ["FAIL"]
    assert _sec009_statuses(_snapshot([_network_policy()])) == ["PASS"]
