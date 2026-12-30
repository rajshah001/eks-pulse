"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_default_service_account,
    check_host_namespaces,
    check_namespace_pod_security,
    check_pod_identity,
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


# --- SEC-059: EKS Pod Identity associations and IAM role trust policies ---

_ACCOUNT = "111122223333"
_ASSOCIATION_ARN = (
    f"arn:aws:eks:us-east-1:{_ACCOUNT}:podidentityassociation/prod-cluster/a-1b2b3c4d5e6f"
)


def _association(namespace: str, service_account: str, role_name: str | None = None) -> dict:
    association: dict[str, object] = {"namespace": namespace, "serviceAccount": service_account}
    if role_name is not None:
        association["iamRole"] = f"arn:aws:iam::{_ACCOUNT}:role/{role_name}"
    return association


def _role(name: str, *statements: dict) -> dict:
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::{_ACCOUNT}:role/{name}",
        "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": list(statements)},
    }


def _trust(
    condition: dict | None = None,
    principal: dict | str | None = None,
    action: str = "sts:AssumeRole",
) -> dict:
    statement: dict[str, object] = {
        "Effect": "Allow",
        "Principal": principal if principal is not None else {"Service": "pods.eks.amazonaws.com"},
        "Action": action,
    }
    if condition is not None:
        statement["Condition"] = condition
    return statement


def _associations_for(*roles: dict) -> list[dict]:
    """Bind one association per role, naming the ServiceAccount after the role."""
    return [_association("prod", role["RoleName"], role["RoleName"]) for role in roles]


def test_sec059_is_registered_with_high_security_severity() -> None:
    assert CHECK_DESCRIPTIONS["SEC-059"][:2] == ("security", "HIGH")


def test_sec059_skips_without_associations_and_passes_when_none_configured() -> None:
    assert check_pod_identity(None, [{"RoleName": "unused"}], []) == []

    results = check_pod_identity([], [], [])
    assert [(r.check_id, r.resource, r.status, r.category) for r in results] == [
        ("SEC-059", "cluster/pod-identity", "PASS", "security")
    ]


def test_sec059_scoped_trust_policies_pass() -> None:
    roles = [
        _role(
            "association-scoped",
            _trust(
                {
                    "StringEquals": {
                        "aws:SourceAccount": _ACCOUNT,
                        "aws:SourceArn": _ASSOCIATION_ARN,
                    }
                }
            ),
        ),
        _role(
            "account-scoped",
            _trust(
                {
                    "StringEquals": {"aws:SourceAccount": _ACCOUNT},
                    "ArnLike": {
                        "aws:SourceArn": f"arn:aws:eks:*:{_ACCOUNT}:podidentityassociation/*/*"
                    },
                }
            ),
        ),
        _role("arn-only", _trust({"ArnEquals": {"aws:SourceArn": _ASSOCIATION_ARN}})),
        _role(
            "lowercase-key-names",
            {
                "effect": "allow",
                "principal": {"service": "PODS.EKS.AMAZONAWS.COM"},
                "action": "sts:*",
                "condition": {"StringEquals": {"aws:sourceaccount": _ACCOUNT}},
            },
        ),
        _role("tag-session-only", _trust(action="sts:TagSession")),
        _role(
            "deny-only",
            {
                "Effect": "Deny",
                "Principal": {"Service": "pods.eks.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
        ),
        _role("other-service", _trust(principal={"Service": "ec2.amazonaws.com"})),
    ]
    results = check_pod_identity(_associations_for(*roles), roles, [])

    assert [(r.status, r.severity) for r in results] == [("PASS", "HIGH")] * len(roles)
    by_res = {r.resource: r for r in results}
    assert by_res["podidentity/prod/association-scoped"].detail == (
        "IAM role 'association-scoped' scopes pods.eks.amazonaws.com trust with "
        "aws:SourceAccount, aws:SourceArn."
    )
    assert "aws:SourceAccount, aws:SourceArn" in by_res["podidentity/prod/account-scoped"].detail
    assert "with aws:SourceArn." in by_res["podidentity/prod/arn-only"].detail
    assert "with aws:SourceAccount." in by_res["podidentity/prod/lowercase-key-names"].detail
    for name in ("tag-session-only", "deny-only", "other-service"):
        detail = by_res[f"podidentity/prod/{name}"].detail
        assert detail == f"IAM role '{name}' does not allow pods.eks.amazonaws.com to assume it."


def test_sec059_flags_trust_without_restrictive_source_conditions() -> None:
    roles = [
        _role("no-condition", _trust()),
        _role(
            "any-account-arn",
            _trust({"ArnLike": {"aws:SourceArn": "arn:aws:eks:*:*:podidentityassociation/*/*"}}),
        ),
        _role("wildcard-account", _trust({"StringLike": {"aws:SourceAccount": "*"}})),
        _role("unrelated-condition", _trust({"StringEquals": {"aws:PrincipalOrgID": "o-abcdef"}})),
        _role(
            "negated-operator",
            _trust({"StringNotEquals": {"aws:SourceAccount": "000000000000"}}),
        ),
        _role(
            "IfExists-operator",
            _trust({"StringLikeIfExists": {"aws:SourceAccount": _ACCOUNT}}),
        ),
        _role(
            "lowercase-unscoped",
            {
                "effect": "ALLOW",
                "principal": {"service": "pods.eks.amazonaws.com"},
                "action": "sts:AssumeRole",
            },
        ),
        _role(
            "not-action",
            {
                "Effect": "Allow",
                "NotAction": "sts:GetCallerIdentity",
                "Principal": {"Service": "pods.eks.amazonaws.com"},
            },
        ),
        _role(
            "scoped-plus-unscoped",
            _trust({"StringEquals": {"aws:SourceAccount": _ACCOUNT}}),
            _trust(),
        ),
    ]
    single_statement = _role("single-statement-object", _trust())
    single_statement["AssumeRolePolicyDocument"]["Statement"] = _trust()
    roles.append(single_statement)
    results = check_pod_identity(_associations_for(*roles), roles, [])

    assert [(r.status, r.severity) for r in results] == [("FAIL", "HIGH")] * len(roles)
    for role_name, result in zip([role["RoleName"] for role in roles], results, strict=True):
        assert result.resource == f"podidentity/prod/{role_name}"
        assert result.detail == (
            f"IAM role '{role_name}' allows pods.eks.amazonaws.com to assume it without "
            "a restrictive aws:SourceAccount or aws:SourceArn condition."
        )


def test_sec059_flags_wildcard_principals() -> None:
    scoped = {"StringEquals": {"aws:SourceAccount": _ACCOUNT}}
    roles = [
        _role("service-star", _trust(scoped, principal={"Service": "*"})),
        _role("account-star", _trust(scoped, principal={"AWS": "*"})),
        _role("string-star", _trust(principal="*")),
    ]
    results = check_pod_identity(_associations_for(*roles), roles, [])

    assert [r.status for r in results] == ["FAIL"] * 3
    assert all("wildcard principal" in r.detail for r in results)


def test_sec059_default_and_cluster_admin_service_accounts() -> None:
    scoped = _trust({"StringEquals": {"aws:SourceAccount": _ACCOUNT}})
    roles = [_role("scoped-role", scoped)]
    bindings = [
        {
            "metadata": {"name": "ops-cluster-admin"},
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [{"kind": "ServiceAccount", "name": "ops-sa", "namespace": "ops"}],
        },
        {
            "metadata": {"name": "team-cluster-admin"},
            "roleRef": {"kind": "ClusterRole", "name": "system:masters"},
            "subjects": [{"kind": "Group", "name": "system:serviceaccounts:team"}],
        },
        {
            "metadata": {"name": "prod-viewers"},
            "roleRef": {"kind": "ClusterRole", "name": "view"},
            "subjects": [{"kind": "ServiceAccount", "name": "readonly-sa", "namespace": "prod"}],
        },
        {
            "metadata": {"name": "malformed-subjects"},
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [
                "not-an-object",
                {"kind": "ServiceAccount", "name": "broken-sa", "namespace": "prod"},
            ],
        },
    ]
    associations = [
        _association("prod", "api-server-sa", "scoped-role"),
        _association("kube-system", "default", "scoped-role"),
        _association("legacy", "default", "scoped-role"),
        _association("ops", "ops-sa", "scoped-role"),
        _association("team", "worker-sa", "scoped-role"),
        _association("prod", "ops-sa", "scoped-role"),
        _association("prod", "readonly-sa", "scoped-role"),
        _association("prod", "broken-sa", "scoped-role"),
    ]
    results = check_pod_identity(associations, roles, bindings)
    by_res = {r.resource: r for r in results}

    assert by_res["podidentity/prod/api-server-sa"].status == "PASS"
    assert by_res["podidentity/prod/ops-sa"].status == "PASS"
    assert by_res["podidentity/prod/readonly-sa"].status == "PASS"

    broken = by_res["podidentity/prod/broken-sa"]
    assert broken.status == "FAIL"
    assert "through ClusterRoleBinding 'malformed-subjects'" in broken.detail

    system_default = by_res["podidentity/kube-system/default"]
    assert system_default.status == "FAIL"
    assert "system namespace 'kube-system'" in system_default.detail

    legacy_default = by_res["podidentity/legacy/default"]
    assert legacy_default.status == "WARN"
    assert "shared 'default' ServiceAccount" in legacy_default.detail

    ops_sa = by_res["podidentity/ops/ops-sa"]
    assert ops_sa.status == "FAIL"
    assert "'cluster-admin'" in ops_sa.detail
    assert "'ops-cluster-admin'" in ops_sa.detail

    assert by_res["podidentity/team/worker-sa"].status == "FAIL"


def test_sec059_warns_when_trust_policy_cannot_be_evaluated() -> None:
    role_arn = f"arn:aws:iam::{_ACCOUNT}:role/"
    roles: list[dict] = [
        {
            "RoleName": "encoded-policy",
            "Arn": f"{role_arn}encoded-policy",
            "AssumeRolePolicyDocument": "%7B%22Version%22%3A%20%222012-10-17%22%7D",
        },
        {"RoleName": "no-policy", "Arn": f"{role_arn}no-policy"},
        _role("unscoped", _trust()),
    ]
    associations = [
        _association("prod", "no-role-arn"),
        _association("prod", "missing-role-sa", "deleted-role"),
        _association("prod", "encoded-sa", "encoded-policy"),
        _association("prod", "no-policy-sa", "no-policy"),
    ]
    results = check_pod_identity(associations, roles, [])

    assert [r.status for r in results] == ["WARN"] * 4
    assert "no iamRole" in results[0].detail
    assert "deleted-role" in results[1].detail
    assert "AssumeRolePolicyDocument" in results[2].detail
    assert "AssumeRolePolicyDocument" in results[3].detail

    combined = check_pod_identity([_association("legacy", "default", "unscoped")], roles, [])
    assert combined[0].status == "FAIL"
    assert "aws:SourceAccount or aws:SourceArn" in combined[0].detail
    assert "shared 'default' ServiceAccount" in combined[0].detail


def test_sec059_resolves_roles_by_account_and_name_regardless_of_path() -> None:
    roles = [_role("pathed-role", _trust({"StringEquals": {"aws:SourceAccount": _ACCOUNT}}))]
    roles[0]["Arn"] = f"arn:aws:iam::{_ACCOUNT}:role/service-roles/pathed-role"
    associations = [
        _association("prod", "full-arn", "service-roles/pathed-role"),
        _association("prod", "arn-without-path", "pathed-role"),
        _association("prod", "not-a-role-arn", "arn:aws:iam::111122223333:user/bot"),
    ]
    other_account = _association("prod", "same-name-other-account", "x")
    other_account["iamRole"] = "arn:aws:iam::999988887777:role/pathed-role"

    results = check_pod_identity([*associations, other_account], roles, [])

    assert [(r.resource, r.status) for r in results] == [
        ("podidentity/prod/full-arn", "PASS"),
        ("podidentity/prod/arn-without-path", "PASS"),
        ("podidentity/prod/not-a-role-arn", "WARN"),
        ("podidentity/prod/same-name-other-account", "WARN"),
    ]


def test_sec059_sanitizes_untrusted_names() -> None:
    roles = [_role("bad\n\x1b[31mrole", _trust())]
    associations = [{"namespace": "prod/x\n", "serviceAccount": "<sa>", "iamRole": roles[0]["Arn"]}]
    results = check_pod_identity(associations, roles, [])

    assert results[0].resource == "podidentity/prod_x/sa"
    assert "bad_role" in results[0].detail
    assert "\x1b" not in results[0].detail
    assert "\n" not in results[0].detail
