"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

import json
import re
from urllib.parse import quote

import pytest

from eks_pulse.checks import (
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_default_service_account,
    check_host_namespaces,
    check_irsa_trust_policies,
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


# --- SEC-062: IRSA trust policy scoping ---

_ACCOUNT = "111122223333"
_HOST = "oidc.eks.us-east-1.amazonaws.com"
# IAM scopes a web identity token's claims under the provider's full path, not its host.
_PROVIDER = f"{_HOST}/id/EXAMPLED539D46D319BCE2F3B14"
_PROVIDER_ARN = f"arn:aws:iam::{_ACCOUNT}:oidc-provider/{_PROVIDER}"
_GITHUB_PROVIDER = f"arn:aws:iam::{_ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"
_EXACT_SUBJECT = "system:serviceaccount:payments:s3-reader"
_EXPECTED_BLOCK = (
    '{"StringEquals": {"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D46D319BCE2F3B14:sub": '
    '"system:serviceaccount:payments:s3-reader", '
    '"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D46D319BCE2F3B14:aud": "sts.amazonaws.com"}}'
)
_FALLBACK_PROVIDER = "oidc.eks.<region>.amazonaws.com/id/<oidc-id>"
_FALLBACK_BLOCK = (
    '{"StringEquals": {"oidc.eks.<region>.amazonaws.com/id/<oidc-id>:sub": '
    '"system:serviceaccount:payments:s3-reader", '
    '"oidc.eks.<region>.amazonaws.com/id/<oidc-id>:aud": "sts.amazonaws.com"}}'
)


def _sa(
    name: str = "s3-reader",
    namespace: str = "payments",
    role_arn: str | None = f"arn:aws:iam::{_ACCOUNT}:role/s3-reader",
) -> dict:
    annotations = {} if role_arn is None else {"eks.amazonaws.com/role-arn": role_arn}
    return {"metadata": {"name": name, "namespace": namespace, "annotations": annotations}}


def _grant(**overrides: object) -> dict:
    statement = {
        "Effect": "Allow",
        "Principal": {"Federated": _PROVIDER_ARN},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {
            "StringEquals": {
                _PROVIDER + ":sub": _EXACT_SUBJECT,
                _PROVIDER + ":aud": "sts.amazonaws.com",
            }
        },
    }
    statement.update(overrides)
    return statement


def _condition(operator: str, values: dict) -> dict:
    return {"Condition": {operator: values}}


def _role(name: str, *statements: dict, document: object | None = None) -> dict:
    if document is None:
        document = {"Version": "2012-10-17", "Statement": list(statements)}
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::{_ACCOUNT}:role/{name}",
        "AssumeRolePolicyDocument": document,
    }


def _evaluate(sa: dict, *roles: dict | None) -> object:
    iam_roles = None if roles == (None,) else [r for r in roles if r is not None]
    results = check_irsa_trust_policies([sa], iam_roles)
    assert len(results) == 1
    return results[0]


def test_sec062_exact_sub_and_aud_pass() -> None:
    result = _evaluate(_sa(), _role("s3-reader", _grant()))
    assert result.check_id == "SEC-062"
    assert result.severity == "HIGH"
    assert result.category == "security"
    assert result.resource == "serviceaccount/payments/s3-reader"
    assert result.status == "PASS"


@pytest.mark.parametrize(
    "statement",
    [
        _grant(Condition={_PROVIDER + ":aud": "x"}),
        _grant(Condition={"StringLike": {_PROVIDER + ":sub": "system:serviceaccount:*:*"}}),
        _grant(Condition={"StringLike": {_PROVIDER + ":sub": "system:serviceaccount:*:s3-reader"}}),
        _grant(
            Condition={
                "StringLike": {_PROVIDER + ":sub": "system:serviceaccount:payment?:s3-reader"}
            }
        ),
        _grant(Condition={"StringLike": {_PROVIDER + ":sub": "system:serviceaccount:*"}}),
        _grant(Condition={"StringLike": {_PROVIDER + ":sub": "*"}}),
        _grant(
            Condition={"StringNotEquals": {_PROVIDER + ":sub": "system:serviceaccount:prod:root"}}
        ),
    ],
    ids=[
        "aud-only",
        "star-both",
        "star-namespace",
        "question-namespace",
        "prefix-star",
        "bare-star",
        "not-equals-sub",
    ],
)
def test_sec062_unscoped_or_cluster_wide_subject_fails(statement: dict) -> None:
    result = _evaluate(_sa(), _role("s3-reader", statement))
    assert result.status == "FAIL"
    assert 'role "s3-reader"' in result.detail
    assert _EXPECTED_BLOCK in result.detail


@pytest.mark.parametrize(
    "provider",
    [
        _PROVIDER,
        "oidc.eks.cn-north-1.amazonaws.com.cn/id/ABCDEF0123456789ABCDEF0123456789",
    ],
    ids=["aws-partition", "aws-cn-partition"],
)
def test_sec062_remediation_keys_carry_the_full_oidc_provider_path(provider: str) -> None:
    wide = _grant(
        Principal={"Federated": f"arn:aws:iam::{_ACCOUNT}:oidc-provider/{provider}"},
        Condition={"StringLike": {provider + ":sub": "system:serviceaccount:*:*"}},
    )
    result = _evaluate(_sa(), _role("s3-reader", wide))
    assert result.status == "FAIL"
    # The host alone would never match a token issued by a provider that has a path.
    assert (
        f'"{provider}:sub": "system:serviceaccount:payments:s3-reader", '
        f'"{provider}:aud": "sts.amazonaws.com"'
    ) in result.detail


def test_sec062_wildcard_federated_principal_without_conditions_fails() -> None:
    unscoped = _evaluate(
        _sa(), _role("s3-reader", _grant(Principal={"Federated": "*"}, Condition={}))
    )
    assert unscoped.status == "FAIL"
    # No provider ARN exists to name, so the keys carry a placeholder provider path.
    assert _FALLBACK_BLOCK in unscoped.detail


@pytest.mark.parametrize(
    "federated",
    [
        f"arn:aws:iam::{_ACCOUNT}:oidc-provider/{_HOST}",
        f"{_PROVIDER_ARN}[/]",
        f"{_PROVIDER_ARN}\x1b[31m",
        f"{_PROVIDER_ARN}\n/evil",
        [
            "*",
            f"arn:aws:iam::{_ACCOUNT}:oidc-provider/{_HOST}.evil.example/id/ABCDEF0123456789",
        ],
    ],
    ids=["host-only", "terminal-markup", "ansi-escape", "truncated-path", "wildcard-look-alike"],
)
def test_sec062_untrustworthy_provider_path_falls_back_to_placeholder(federated: object) -> None:
    wide = _grant(
        Principal={"Federated": federated},
        Condition={"StringLike": {_PROVIDER + ":sub": "system:serviceaccount:*:*"}},
    )
    result = _evaluate(_sa(), _role("s3-reader", wide))
    assert result.status == "FAIL"
    assert _FALLBACK_BLOCK in result.detail
    # Nothing from the principal reaches the suggested condition keys.
    assert re.findall(r'"(oidc\.eks\.[^"]*)": ', result.detail) == [
        _FALLBACK_PROVIDER + ":sub",
        _FALLBACK_PROVIDER + ":aud",
    ]
    assert "\x1b" not in result.detail and "[" not in result.detail


def test_sec062_named_provider_wins_over_a_wildcard_principal() -> None:
    mixed = _grant(
        Principal={"Federated": ["*", _PROVIDER_ARN]}, Condition={_PROVIDER + ":aud": "x"}
    )
    result = _evaluate(_sa(), _role("s3-reader", mixed))
    assert result.status == "FAIL"
    assert _EXPECTED_BLOCK in result.detail


def test_sec062_namespace_wildcard_missing_aud_and_literal_star_warn() -> None:
    cases = [
        _grant(Condition={"StringLike": {_PROVIDER + ":sub": "system:serviceaccount:payments:*"}}),
        _grant(
            Condition={"StringLike": {_PROVIDER + ":sub": "system:serviceaccount:payments:s3-*"}}
        ),
        _grant(Condition={"StringEquals": {_PROVIDER + ":sub": _EXACT_SUBJECT}}),
        _grant(
            Condition={
                "StringEquals": {_PROVIDER + ":sub": _EXACT_SUBJECT},
                "StringLike": {_PROVIDER + ":aud": "*"},
            }
        ),
        _grant(Condition={"StringEquals": {_PROVIDER + ":sub": "system:serviceaccount:*:*"}}),
    ]
    for statement in cases:
        result = _evaluate(_sa(), _role("s3-reader", statement))
        assert result.status == "WARN", result.detail
        assert _EXPECTED_BLOCK in result.detail

    namespace_case = _evaluate(_sa(), _role("s3-reader", cases[0]))
    assert 'namespace "payments"' in namespace_case.detail


def test_sec062_weakest_statement_decides_and_is_identified() -> None:
    weak_aud = _grant(Condition={"StringEquals": {_PROVIDER + ":sub": _EXACT_SUBJECT}})
    result = _evaluate(_sa(), _role("s3-reader", _grant(), weak_aud))
    assert result.status == "WARN"
    assert "statement 2" in result.detail

    wide = _grant(Condition={"StringLike": {_PROVIDER + ":sub": "system:serviceaccount:*:*"}})
    result = _evaluate(_sa(), _role("s3-reader", weak_aud, _grant(), wide))
    assert result.status == "FAIL"
    assert "statement 3" in result.detail
    assert "statement 2" not in result.detail


def test_sec062_non_irsa_service_accounts_and_roles_produce_no_result() -> None:
    service_accounts = [
        _sa("plain", role_arn=None),
        _sa("empty-annotation", role_arn=None),
        {"metadata": {"name": "blank", "annotations": {"eks.amazonaws.com/role-arn": "   "}}},
        {"metadata": {"name": "blank", "annotations": {"eks.amazonaws.com/role-arn": 123}}},
        _sa("ec2", role_arn=f"arn:aws:iam::{_ACCOUNT}:role/ec2-instance-role"),
        _sa("github", role_arn=f"arn:aws:iam::{_ACCOUNT}:role/github-oidc"),
        _sa("cross-account", role_arn=f"arn:aws:iam::{_ACCOUNT}:role/other-account"),
        _sa("assume-role", role_arn=f"arn:aws:iam::{_ACCOUNT}:role/assume-role"),
    ]
    iam_roles = [
        _role(
            "ec2-instance-role",
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
        ),
        _role(
            "github-oidc",
            _grant(
                Principal={"Federated": _GITHUB_PROVIDER},
                Condition={
                    "StringLike": {"token.actions.githubusercontent.com:sub": "repo:org/repo:*"}
                },
            ),
        ),
        _role(
            "other-account",
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::444455556666:root"},
                "Action": "sts:AssumeRole",
            },
        ),
        _role(
            "assume-role",
            _grant(Action="sts:AssumeRole"),
        ),
    ]
    assert check_irsa_trust_policies(service_accounts, iam_roles) == []


def test_sec062_unverifiable_trust_policy_warns_with_export_command() -> None:
    sa = _sa("app", role_arn=f"arn:aws:iam::{_ACCOUNT}:role/team-irsa/app-role")

    missing_file = _evaluate(sa, None)
    assert missing_file.status == "WARN"
    assert "iam_roles.json" in missing_file.detail
    assert "aws iam get-role --role-name app-role --output json" in missing_file.detail

    missing_role = _evaluate(sa, _role("unrelated", _grant()))
    assert missing_role.status == "WARN"
    assert "aws iam get-role --role-name app-role --output json" in missing_role.detail

    truncated = quote(json.dumps(_role("x", _grant())["AssumeRolePolicyDocument"]), safe="")[:60]
    undecodable = _evaluate(
        sa,
        {
            "Arn": f"arn:aws:iam::{_ACCOUNT}:role/team-irsa/app-role",
            "RoleName": "app-role",
            "AssumeRolePolicyDocument": truncated,
        },
    )
    assert undecodable.status == "WARN"
    assert "aws iam get-role --role-name app-role --output json" in undecodable.detail

    no_document = _evaluate(
        sa, {"Arn": sa["metadata"]["annotations"]["eks.amazonaws.com/role-arn"]}
    )
    assert no_document.status == "WARN"


@pytest.mark.parametrize("shape", ["object", "json-string", "url-encoded"])
def test_sec062_accepts_object_string_and_url_encoded_policy_documents(shape: str) -> None:
    document = {"Version": "2012-10-17", "Statement": [_grant()]}
    if shape == "json-string":
        document = json.dumps(document)
    elif shape == "url-encoded":
        document = quote(json.dumps(document), safe="")
    assert _evaluate(_sa(), _role("s3-reader", document=document)).status == "PASS"


def test_sec062_action_patterns_and_multi_valued_conditions() -> None:
    assert _evaluate(_sa(), _role("s3-reader", _grant(Action="sts:*"))).status == "PASS"
    assert (
        _evaluate(
            _sa(), _role("s3-reader", _grant(Action=["sts:GetCallerIdentity", "sts:Assume*"]))
        ).status
        == "PASS"
    )
    assert (
        _evaluate(
            _sa(),
            _role(
                "s3-reader",
                _grant(Action="sts:*", Condition={"StringEquals": {_PROVIDER + ":aud": "x"}}),
            ),
        ).status
        == "FAIL"
    )

    subjects = [_EXACT_SUBJECT, "system:serviceaccount:audit:ledger"]
    both_exact = {
        "StringEquals": {_PROVIDER + ":sub": subjects, _PROVIDER + ":aud": "sts.amazonaws.com"}
    }
    assert _evaluate(_sa(), _role("s3-reader", _grant(Condition=both_exact))).status == "PASS"

    one_wide = {"StringLike": {_PROVIDER + ":sub": [_EXACT_SUBJECT, "system:serviceaccount:*:*"]}}
    result = _evaluate(_sa(), _role("s3-reader", _grant(Condition=one_wide)))
    assert result.status == "FAIL"
    assert "system:serviceaccount:*:*" in result.detail

    # A wildcard that cannot match a Kubernetes subject is not an IRSA exposure.
    other_provider = {
        "StringLike": {
            _PROVIDER + ":sub": [_EXACT_SUBJECT, "repo:org/repo:*"],
            _PROVIDER + ":aud": "sts.amazonaws.com",
        }
    }
    assert _evaluate(_sa(), _role("s3-reader", _grant(Condition=other_provider))).status == "PASS"

    single_statement_object = {"Version": "2012-10-17", "Statement": _grant()}
    # A wildcard Federated principal is still scoped when sub and aud are pinned exactly.
    assert _evaluate(_sa(), _role("s3-reader", document=single_statement_object)).status == "PASS"
    wildcard_principal = _grant(Principal={"Federated": "*"})
    assert _evaluate(_sa(), _role("s3-reader", wildcard_principal)).status == "PASS"


def test_sec062_untrusted_policy_text_cannot_inject_terminal_markup() -> None:
    hostile = "system:serviceaccount:\x1b[31m[/]*\x1b[0m:s3-reader"
    result = _evaluate(
        _sa(), _role("s3-reader", _grant(Condition={"StringLike": {_PROVIDER + ":sub": hostile}}))
    )
    assert result.status == "FAIL"
    assert "\x1b" not in result.detail
    assert "[/]" not in result.detail
    assert "(/)" in result.detail
    assert _EXPECTED_BLOCK in result.detail


def test_sec062_malformed_policy_and_role_shapes_never_raise() -> None:
    service_accounts = [_sa(), _sa("plain", role_arn=None), {"metadata": None}, {"metadata": {}}]
    statements = [
        {"Effect": "Allow", "Action": None, "Principal": None},
        _grant(Principal={"Federated": [None, 1]}, Action=[None, 1], Condition=None),
        _grant(Principal={"Federated": "*"}, Condition={"StringLike": None}),
        _grant(Condition={"StringLike": {_PROVIDER + ":sub": [None, 1, {"a": 2}]}}),
        _grant(Condition={"StringEquals": {None: "x"}}),
        _grant(Action=None, Condition="not a mapping"),
    ]
    documents = [
        None,
        {"Statement": None},
        {"Statement": [None, 1]},
        *({"Statement": [statement]} for statement in statements),
        {"Statement": statements},
    ]
    roles = [None, {}, {"Arn": 1}] + [
        {
            "Arn": f"arn:aws:iam::{_ACCOUNT}:role/s3-reader",
            "RoleName": None,
            "AssumeRolePolicyDocument": document,
        }
        for document in documents
    ]

    evaluated = 0
    for role in roles:
        results = check_irsa_trust_policies(service_accounts, [role])
        evaluated += len(results)
        assert all(r.check_id == "SEC-062" and "[" not in r.detail for r in results)
    # Three role records cannot be resolved (WARN) and four malformed web identity grants are
    # still evaluated and reported (FAIL) instead of being skipped or raising.
    assert evaluated == 8
