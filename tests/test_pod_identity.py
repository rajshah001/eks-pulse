"""Unit tests for the EKS Pod Identity association snapshot loader and SEC-010 check."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    check_pod_identity_associations,
    run_security_checks,
)
from eks_pulse.cli import app
from eks_pulse.collect import (
    LIVE_COMMANDS,
    POD_IDENTITY_FILENAME,
    ClusterSnapshot,
    collect_dir,
)
from eks_pulse.score import compute_score

runner = CliRunner()

_ACCOUNT = "111122223333"
_ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
_OIDC_PROVIDER = "oidc.eks.us-west-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
_IAM_FIELDS = ("assumeRolePolicyDocument", "attachedPolicyArns", "inlinePolicyStatements")


def _trust_statement(**overrides: object) -> dict:
    """Build the AWS-recommended Pod Identity trust statement, then apply ``overrides``."""
    statement: dict = {
        "Effect": "Allow",
        "Principal": {"Service": "pods.eks.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"],
        "Condition": {
            "StringEquals": {
                "aws:SourceAccount": _ACCOUNT,
                "eks-auth:pod-namespace": "prod",
                "eks-auth:pod-service-account-name": "app",
            },
            "StringLike": {"eks-auth:pod-uid": "*"},
        },
    }
    statement.update(overrides)
    return statement


def _trust_policy(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _association(**overrides: object) -> dict:
    """Build a well-scoped ``prod/app`` association, then apply ``overrides``."""
    association: dict = {
        "associationArn": (
            "arn:aws:eks:us-west-2:111122223333:podidentityassociation/prod/a-1b2c3d4e5f6a7b8c"
        ),
        "roleArn": f"arn:aws:iam::{_ACCOUNT}:role/app-pod-identity",
        "namespace": "prod",
        "serviceAccount": "app",
        "assumeRolePolicyDocument": _trust_policy(_trust_statement()),
        "attachedPolicyArns": ["arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"],
        "inlinePolicyStatements": [
            {
                "Effect": "Allow",
                "Action": "sqs:SendMessage",
                "Resource": f"arn:aws:sqs:us-west-2:{_ACCOUNT}:queue/app",
            }
        ],
    }
    association.update(overrides)
    return association


def _check(association: dict) -> object:
    """Run SEC-010 on one association and return its single result."""
    (result,) = check_pod_identity_associations([association])
    return result


def _write_required_manifests(directory: Path) -> None:
    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in LIVE_COMMANDS:
        (directory / filename).write_text(empty_list, encoding="utf-8")


# --- SEC-010: EKS Pod Identity association trust policy and permissions ---


def test_sec010_no_file_or_empty_list_gives_no_results() -> None:
    assert check_pod_identity_associations(None) == []
    assert check_pod_identity_associations([]) == []


def test_sec010_scoped_trust_policy_and_least_privilege_pass() -> None:
    result = _check(_association())
    assert result.check_id == "SEC-010"
    assert result.severity == "HIGH"
    assert result.category == "security"
    assert result.resource == "pod-identity-association/prod/app"
    assert result.status == "PASS"


@pytest.mark.parametrize(
    "principal",
    [
        pytest.param("*", id="bare-star"),
        pytest.param({"AWS": "*"}, id="aws-star"),
        pytest.param({"Service": ["pods.eks.amazonaws.com", "*"]}, id="service-list"),
        pytest.param({"AWS": "arn:aws:iam::*:root"}, id="any-account-root"),
    ],
)
def test_sec010_fails_on_wildcard_principal(principal: object) -> None:
    policy = _trust_policy(_trust_statement(Principal=principal))
    result = _check(_association(assumeRolePolicyDocument=policy))
    assert result.status == "FAIL"
    assert "Trust policy Allow statement 1 has a wildcard Principal." in result.detail


def test_sec010_fails_on_allow_statement_without_condition() -> None:
    unscoped = _trust_statement()
    del unscoped["Condition"]
    result = _check(_association(assumeRolePolicyDocument=_trust_policy(unscoped)))
    assert result.status == "FAIL"
    assert "Trust policy Allow statement 1 has no Condition." in result.detail


def test_sec010_evaluates_single_object_trust_statement() -> None:
    unscoped = _trust_statement()
    del unscoped["Condition"]
    policy = {"Version": "2012-10-17", "Statement": unscoped}
    result = _check(_association(assumeRolePolicyDocument=policy))
    assert result.status == "FAIL"
    assert "has no Condition" in result.detail


@pytest.mark.parametrize("effect", ["Deny", "deny"])
def test_sec010_ignores_deny_trust_statement_with_wildcard_principal(effect: str) -> None:
    deny = {"Effect": effect, "Principal": "*", "Action": "*"}
    policy = _trust_policy(_trust_statement(), deny)
    result = _check(_association(assumeRolePolicyDocument=policy))
    assert result.status == "PASS"


def test_sec010_treats_statement_without_effect_as_allow() -> None:
    unscoped = _trust_statement(Principal="*")
    del unscoped["Effect"]
    del unscoped["Condition"]
    result = _check(
        _association(
            assumeRolePolicyDocument=_trust_policy(unscoped),
            inlinePolicyStatements=[{"Action": "*", "Resource": "*"}],
        )
    )
    assert result.status == "FAIL"
    assert "has a wildcard Principal." in result.detail
    assert "has no Condition." in result.detail
    assert "Action '*' on Resource '*'." in result.detail


def test_sec010_missing_or_unsafe_names_get_safe_fallbacks() -> None:
    result = _check(_association(namespace=None, serviceAccount="\x1b[31mevil\n<script>"))
    assert result.resource == "pod-identity-association/unknown-namespace/evil_script"


@pytest.mark.parametrize(
    "arn",
    [
        pytest.param(_ADMIN_POLICY_ARN, id="aws-managed"),
        pytest.param("arn:aws-us-gov:iam::aws:policy/AdministratorAccess", id="govcloud"),
        pytest.param(
            f"arn:aws:iam::{_ACCOUNT}:policy/team/AdministratorAccess",
            id="customer-managed-with-path",
        ),
    ],
)
def test_sec010_fails_on_administrator_access_attached(arn: str) -> None:
    result = _check(
        _association(attachedPolicyArns=["arn:aws:iam::aws:policy/ReadOnlyAccess", arn])
    )
    assert result.status == "FAIL"
    assert "Attached policy 'AdministratorAccess' grants administrator access." in (result.detail)


@pytest.mark.parametrize(
    ("action", "resource"),
    [
        pytest.param("*", "*", id="scalars"),
        pytest.param(
            ["s3:GetObject", "*"],
            ["arn:aws:s3:::bucket/*", "*"],
            id="lists",
        ),
    ],
)
def test_sec010_fails_on_inline_wildcard_action_and_resource(
    action: object, resource: object
) -> None:
    inline = [{"Effect": "Allow", "Action": action, "Resource": resource}]
    result = _check(_association(inlinePolicyStatements=inline))
    assert result.status == "FAIL"
    assert "Inline policy Allow statement grants Action '*' on Resource '*'." in result.detail


@pytest.mark.parametrize(
    "statement",
    [
        pytest.param(
            {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::bucket/*"},
            id="scoped-resource",
        ),
        pytest.param(
            {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
            id="scoped-action",
        ),
        pytest.param({"Effect": "Deny", "Action": "*", "Resource": "*"}, id="deny"),
    ],
)
def test_sec010_passes_scoped_or_deny_inline_statements(statement: dict) -> None:
    result = _check(_association(inlinePolicyStatements=[statement]))
    assert result.status == "PASS"


@pytest.mark.parametrize(
    "operator",
    [
        pytest.param("StringLike", id="stringlike"),
        pytest.param("ForAnyValue:StringLike", id="for-any-value"),
    ],
)
def test_sec010_warns_on_stringlike_wildcard_sub_condition(operator: str) -> None:
    statement = _trust_statement(
        Principal={"Federated": f"arn:aws:iam::{_ACCOUNT}:oidc-provider/{_OIDC_PROVIDER}"},
        Action="sts:AssumeRoleWithWebIdentity",
        Condition={
            "StringEquals": {
                "aws:SourceAccount": _ACCOUNT,
                f"{_OIDC_PROVIDER}:aud": "sts.amazonaws.com",
            },
            operator: {f"{_OIDC_PROVIDER}:sub": "system:serviceaccount:prod:*"},
        },
    )
    result = _check(_association(assumeRolePolicyDocument=_trust_policy(statement)))
    assert result.status == "WARN"
    assert "Trust policy Allow statement 1 scopes ':sub' with a StringLike wildcard." in (
        result.detail
    )


def test_sec010_warns_on_missing_source_account_condition() -> None:
    statement = _trust_statement(Condition={"StringEquals": {"eks-auth:pod-namespace": "prod"}})
    result = _check(_association(assumeRolePolicyDocument=_trust_policy(statement)))
    assert result.status == "WARN"
    assert "Trust policy Allow statement 1 has no aws:SourceAccount condition." in result.detail


@pytest.mark.parametrize(
    ("operator", "value"),
    [
        pytest.param("StringEquals", "system:serviceaccount:prod:app", id="exact"),
        pytest.param("StringEquals", "system:serviceaccount:prod:*", id="stringequals-star"),
        pytest.param("StringNotLike", "system:serviceaccount:prod:*", id="stringnotlike-star"),
    ],
)
def test_sec010_passes_sub_condition_unless_operator_is_stringlike(
    operator: str, value: str
) -> None:
    condition: dict = {"StringEquals": {"aws:SourceAccount": _ACCOUNT}}
    condition.setdefault(operator, {})[f"{_OIDC_PROVIDER}:sub"] = value
    statement = _trust_statement(
        Principal={"Federated": f"arn:aws:iam::{_ACCOUNT}:oidc-provider/{_OIDC_PROVIDER}"},
        Condition=condition,
    )
    result = _check(_association(assumeRolePolicyDocument=_trust_policy(statement)))
    assert result.status == "PASS"


def test_sec010_matches_condition_keys_and_operators_case_insensitively() -> None:
    statement = _trust_statement(
        Condition={
            "stringequals": {"AWS:SOURCEACCOUNT": _ACCOUNT},
            "ForAnyValue:StringLike": {
                f"{_OIDC_PROVIDER}:SUB": ["system:serviceaccount:prod:app", "*"]
            },
        },
    )
    result = _check(_association(assumeRolePolicyDocument=_trust_policy(statement)))
    assert result.status == "WARN"
    assert "StringLike" in result.detail
    assert "aws:SourceAccount" not in result.detail


def test_sec010_fail_outranks_warn_and_lists_every_fail_reason() -> None:
    unscoped_source = _trust_statement(
        Condition={"StringEquals": {"eks-auth:pod-namespace": "prod"}}
    )
    association = _association(
        assumeRolePolicyDocument=_trust_policy(unscoped_source, _trust_statement(Principal="*")),
        attachedPolicyArns=[_ADMIN_POLICY_ARN],
        inlinePolicyStatements=[{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    )
    result = _check(association)
    assert result.status == "FAIL"
    assert "Trust policy Allow statement 2 has a wildcard Principal." in result.detail
    assert "Attached policy 'AdministratorAccess' grants administrator access." in result.detail
    assert "Inline policy Allow statement grants Action '*' on Resource '*'." in result.detail
    assert "aws:SourceAccount" not in result.detail


def test_sec010_emits_one_result_per_association_in_order() -> None:
    associations = [
        _association(),
        _association(namespace="staging", attachedPolicyArns=[_ADMIN_POLICY_ARN]),
    ]
    results = check_pod_identity_associations(associations)
    assert [(r.resource, r.status) for r in results] == [
        ("pod-identity-association/prod/app", "PASS"),
        ("pod-identity-association/staging/app", "FAIL"),
    ]


def test_sec010_association_without_iam_data_passes_as_not_evaluated() -> None:
    association = _association()
    for field in _IAM_FIELDS:
        del association[field]
    result = _check(association)
    assert result.status == "PASS"
    assert "not evaluated" in result.detail


def test_sec010_is_registered_and_picked_up_by_run_security_checks() -> None:
    assert CHECK_DESCRIPTIONS["SEC-010"] == (
        "security",
        "HIGH",
        "EKS Pod Identity association grants an unscoped trust policy or administrator access",
    )

    without_file = run_security_checks(
        ClusterSnapshot(pods=[], nodes=[], namespaces=[], cluster_role_bindings=[])
    )
    assert not any(r.check_id == "SEC-010" for r in without_file)

    flagged = run_security_checks(
        ClusterSnapshot(
            pods=[],
            nodes=[],
            namespaces=[],
            cluster_role_bindings=[],
            pod_identity_associations=[_association(attachedPolicyArns=[_ADMIN_POLICY_ARN])],
        )
    )
    assert [(r.check_id, r.status) for r in flagged] == [("SEC-010", "FAIL")]
    summary = compute_score(flagged)
    assert (summary.total, summary.failed, summary.overall_score) == (1, 1, 0.0)


# --- Snapshot loading ---


def test_collect_dir_missing_pod_identity_file_leaves_none(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    assert collect_dir(tmp_path).pod_identity_associations is None


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        pytest.param([_association()], [_association()], id="array"),
        pytest.param({"associations": [_association()]}, [_association()], id="associations-key"),
        pytest.param([], [], id="empty-array"),
    ],
)
def test_collect_dir_loads_pod_identity_file(
    tmp_path: Path, payload: object, expected: list[dict]
) -> None:
    _write_required_manifests(tmp_path)
    (tmp_path / POD_IDENTITY_FILENAME).write_text(json.dumps(payload), encoding="utf-8")
    assert collect_dir(tmp_path).pod_identity_associations == expected


def test_collect_dir_keeps_all_association_keys(tmp_path: Path) -> None:
    association = _association(clusterName="prod-cluster", tags={"team": "payments"})
    _write_required_manifests(tmp_path)
    (tmp_path / POD_IDENTITY_FILENAME).write_text(json.dumps([association]), encoding="utf-8")
    assert collect_dir(tmp_path).pod_identity_associations == [association]


def test_collect_dir_allows_null_optional_iam_fields(tmp_path: Path) -> None:
    association = _association(
        assumeRolePolicyDocument=None, attachedPolicyArns=None, inlinePolicyStatements=None
    )
    _write_required_manifests(tmp_path)
    (tmp_path / POD_IDENTITY_FILENAME).write_text(json.dumps([association]), encoding="utf-8")
    assert collect_dir(tmp_path).pod_identity_associations == [association]


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"namespace": "prod"}, id="object-without-associations"),
        pytest.param({"associations": {"namespace": "prod"}}, id="associations-not-array"),
        pytest.param(
            [_association(), "arn:aws:eks:us-west-2:111122223333:podidentityassociation/x"],
            id="entry-not-object",
        ),
        pytest.param(
            [_association(assumeRolePolicyDocument="%7B%22Version%22%3A%222012-10-17%22%7D")],
            id="trust-policy-not-object",
        ),
        pytest.param(
            [_association(attachedPolicyArns=_ADMIN_POLICY_ARN)], id="attached-policies-not-array"
        ),
        pytest.param(
            [_association(attachedPolicyArns=[{"PolicyArn": _ADMIN_POLICY_ARN}])],
            id="attached-policy-not-string",
        ),
        pytest.param(
            [_association(inlinePolicyStatements={"Effect": "Allow"})],
            id="inline-statements-not-array",
        ),
        pytest.param(
            [_association(inlinePolicyStatements=["*"])], id="inline-statement-not-object"
        ),
    ],
)
def test_collect_dir_rejects_malformed_pod_identity_file(tmp_path: Path, payload: object) -> None:
    _write_required_manifests(tmp_path)
    (tmp_path / POD_IDENTITY_FILENAME).write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="pod_identity_associations.json"):
        collect_dir(tmp_path)


# --- End to end ---


def test_cli_scan_reports_sec010_from_pod_identity_snapshot(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    associations = [
        _association(),
        _association(namespace="staging", attachedPolicyArns=[_ADMIN_POLICY_ARN]),
    ]
    (tmp_path / POD_IDENTITY_FILENAME).write_text(json.dumps(associations), encoding="utf-8")

    res = runner.invoke(
        app, ["scan", "--input-dir", str(tmp_path), "--format", "json", "--min-score", "0"]
    )

    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert [(r["resource"], r["status"]) for r in payload["results"]] == [
        ("pod-identity-association/prod/app", "PASS"),
        ("pod-identity-association/staging/app", "FAIL"),
    ]
    assert payload["totals"] == {"total": 2, "passed": 1, "warned": 0, "failed": 1}


def test_cli_exits_1_on_malformed_pod_identity_file(tmp_path: Path) -> None:
    _write_required_manifests(tmp_path)
    malformed = [_association(attachedPolicyArns=_ADMIN_POLICY_ARN)]
    (tmp_path / POD_IDENTITY_FILENAME).write_text(json.dumps(malformed), encoding="utf-8")

    res = runner.invoke(app, ["scan", "--input-dir", str(tmp_path), "--format", "json"])

    assert res.exit_code == 1
    assert "attachedPolicyArns" in res.output
