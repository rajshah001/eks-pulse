"""Unit tests for the IRSA ServiceAccount snapshot loader and SEC-056 check."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from eks_pulse.checks import CHECK_DESCRIPTIONS, check_irsa_service_accounts, run_security_checks
from eks_pulse.cli import app
from eks_pulse.collect import (
    IAM_ROLES_FILENAME,
    LIVE_COMMANDS,
    SERVICE_ACCOUNTS_FILENAME,
    ClusterSnapshot,
    collect_dir,
)
from eks_pulse.score import compute_score

runner = CliRunner()

_ACCOUNT = "111122223333"
_ROLE_ARN = f"arn:aws:iam::{_ACCOUNT}:role/s3-reader"
_OIDC_PROVIDER = (
    f"arn:aws:iam::{_ACCOUNT}:oidc-provider/"
    "oidc.eks.us-west-2.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
)
_ROLE_ARN_ANNOTATION = "eks.amazonaws.com/role-arn"
FIXTURE_DIR = Path(__file__).parent / "fixtures" / "small-cluster"


def _sa(
    name: str = "s3-reader",
    namespace: str = "prod",
    annotations: dict[str, str] | None = None,
) -> dict:
    if annotations is None:
        annotations = {_ROLE_ARN_ANNOTATION: _ROLE_ARN}
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": name, "namespace": namespace, "annotations": annotations},
    }


def _hardened(name: str = "s3-reader", namespace: str = "prod", arn: str = _ROLE_ARN) -> dict:
    """Build an IRSA ServiceAccount whose annotations pass every annotation rule."""
    return _sa(
        name,
        namespace,
        {_ROLE_ARN_ANNOTATION: arn, "eks.amazonaws.com/sts-regional-endpoints": "true"},
    )


def _trust_statement(**overrides: object) -> dict:
    """Build the AWS-documented IRSA trust statement for ``prod/s3-reader``."""
    statement: dict = {
        "Effect": "Allow",
        "Principal": {"Federated": _OIDC_PROVIDER},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {
            "StringEquals": {
                f"{_OIDC_PROVIDER}:aud": "sts.amazonaws.com",
                f"{_OIDC_PROVIDER}:sub": "system:serviceaccount:prod:s3-reader",
            }
        },
    }
    statement.update(overrides)
    return statement


def _trust_policy(*statements: object) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _role(*statements: object, arn: str = _ROLE_ARN) -> dict:
    return {
        "RoleName": arn.rsplit("/", 1)[-1],
        "Arn": arn,
        "AssumeRolePolicyDocument": _trust_policy(*statements),
    }


def _check(service_accounts: list[dict], iam_roles: list[dict] | None = None) -> list:
    return check_irsa_service_accounts(service_accounts, iam_roles)


def _one(sa: dict, iam_roles: list[dict] | None = None) -> object:
    (result,) = _check([sa], iam_roles)
    return result


def _snapshot(**overrides: object) -> ClusterSnapshot:
    fields: dict = {
        "pods": [],
        "nodes": [],
        "namespaces": [],
        "cluster_role_bindings": [],
        "ec2_instances": None,
        "service_accounts": None,
        "iam_roles": None,
    }
    fields.update(overrides)
    return ClusterSnapshot(**fields)


# --- Registration ---


def test_sec056_is_registered_as_high_security_check() -> None:
    assert CHECK_DESCRIPTIONS["SEC-056"][0:2] == ("security", "HIGH")
    results = run_security_checks(_snapshot(service_accounts=[_sa()]))
    assert [r.check_id for r in results if r.check_id == "SEC-056"] == ["SEC-056"]


# --- SEC-056: ServiceAccount annotation rules ---


def test_sec056_no_service_account_data_or_no_irsa_gives_no_results() -> None:
    assert check_irsa_service_accounts(None, None) == []
    assert check_irsa_service_accounts([], None) == []
    unannotated = _sa(annotations={"eks.amazonaws.com/sts-regional-endpoints": "true"})
    blank = _sa(annotations={_ROLE_ARN_ANNOTATION: "   "})
    assert _check([unannotated, blank]) == []


def test_sec056_dedicated_least_privilege_service_account_passes() -> None:
    result = _one(_hardened())
    assert result.severity == "HIGH"
    assert result.category == "security"
    assert result.resource == "serviceaccount/prod/s3-reader"
    assert result.status == "PASS"
    assert "iam_roles.json" in result.detail


def test_sec056_fails_when_default_service_account_is_bound_to_role() -> None:
    result = _one(_sa("default", "legacy"))
    assert result.status == "FAIL"
    assert result.resource == "serviceaccount/legacy/default"
    assert "default ServiceAccount" in result.detail
    assert _ROLE_ARN in result.detail


@pytest.mark.parametrize(
    "arn",
    [
        pytest.param("s3-reader", id="bare-name"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:user/s3-reader", id="user-not-role"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT[:10]}:role/s3-reader", id="short-account"),
        pytest.param(f"arn:aws:sts::{_ACCOUNT}:assumed-role/s3-reader/sess", id="sts-arn"),
        pytest.param("arn:aws:s3:::bucket", id="wrong-service"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/s3 reader", id="space"),
        pytest.param(" https://example.invalid/role", id="url"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/", id="empty-role-name"),
    ],
)
def test_sec056_fails_on_malformed_role_arn(arn: str) -> None:
    result = _one(_sa(annotations={_ROLE_ARN_ANNOTATION: arn}))
    assert result.status == "FAIL"
    assert "not a valid IAM role ARN" in result.detail


@pytest.mark.parametrize("partition", ["aws", "aws-cn", "aws-us-gov"])
def test_sec056_accepts_every_partition_role_path(partition: str) -> None:
    arn = f"arn:{partition}:iam::{_ACCOUNT}:role/team-a/svc.reader+=,@_x-1"
    assert _one(_hardened(arn=arn)).status == "PASS"


@pytest.mark.parametrize(
    "arn",
    [
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/*", id="role-star"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/team/*", id="path-star"),
        pytest.param("arn:aws:iam::*:role/s3-reader", id="account-star"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/s?-reader", id="question-mark"),
    ],
)
def test_sec056_fails_on_wildcard_role_arn(arn: str) -> None:
    result = _one(_hardened(arn=arn))
    assert result.status == "FAIL"
    assert "wildcard" in result.detail


@pytest.mark.parametrize(
    "arn",
    [
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/cluster-admin", id="cluster-admin"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/AdministratorAccess", id="managed-policy-name"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/team/PowerUser", id="path-and-power-user"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/eks_admin", id="underscore"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/AdminRole", id="camel-case-word"),
        pytest.param(
            f"arn:aws:iam::{_ACCOUNT}:role/Stack-AdminRole-1X2Y3Z4W5D6E7",
            id="cloudformation-physical-name",
        ),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/PowerUserBot", id="camel-case-power-user"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/team/admin/", id="trailing-path"),
    ],
)
def test_sec056_warns_on_admin_named_role_arn(arn: str) -> None:
    result = _one(_hardened(arn=arn))
    assert result.status == "WARN"
    assert "administrator naming pattern" in result.detail


@pytest.mark.parametrize(
    "arn",
    [
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/s3-reader", id="reader"),
        pytest.param(
            f"arn:aws:iam::{_ACCOUNT}:role/administrative-assistant", id="administrative-prefix"
        ),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/root/us-east-1/s3-reader", id="root-path"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/powerbroker", id="power-prefix"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/DomainOwners", id="admin-inside-word"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/PowerBroker", id="camel-case-power-prefix"),
        pytest.param(f"arn:aws:iam::{_ACCOUNT}:role/Administrate", id="administrate"),
    ],
)
def test_sec056_does_not_warn_on_non_admin_names(arn: str) -> None:
    result = _one(_hardened(arn=arn))
    assert result.status == "PASS"


def test_sec056_warns_regional_sts_is_unpinned_opted_out_or_invalid() -> None:
    absent = _one(_sa())
    assert absent.status == "WARN"
    assert "does not set eks.amazonaws.com/sts-regional-endpoints=true" in absent.detail

    opted_out = _one(
        _sa(
            annotations={
                _ROLE_ARN_ANNOTATION: _ROLE_ARN,
                "eks.amazonaws.com/sts-regional-endpoints": "false",
            }
        )
    )
    assert opted_out.status == "WARN"
    assert "=false opts out of the recommended regional STS endpoints" in opted_out.detail

    invalid = _one(
        _sa(
            annotations={
                _ROLE_ARN_ANNOTATION: _ROLE_ARN,
                "eks.amazonaws.com/sts-regional-endpoints": "regional",
            }
        )
    )
    assert invalid.status == "WARN"
    assert "invalid eks.amazonaws.com/sts-regional-endpoints value 'regional'" in invalid.detail


@pytest.mark.parametrize("value", ["True", "TRUE", "t", "1"])
def test_sec056_accepts_every_webhook_truthy_regional_value(value: str) -> None:
    sa = _sa(
        annotations={
            _ROLE_ARN_ANNOTATION: _ROLE_ARN,
            "eks.amazonaws.com/sts-regional-endpoints": value,
        }
    )
    assert _one(sa).status == "PASS"


def test_sec056_fail_outranks_warn_and_lists_every_finding() -> None:
    arn = f"arn:aws:iam::{_ACCOUNT}:role/cluster-admin"
    result = _one(_sa("default", "legacy", {_ROLE_ARN_ANNOTATION: arn}))
    assert result.status == "FAIL"
    assert "default ServiceAccount" in result.detail
    assert "administrator naming pattern" in result.detail
    assert "sts-regional-endpoints" in result.detail


def test_sec056_bounds_untrusted_annotation_values_in_detail() -> None:
    oversized = "x" * 5000
    result = _one(_sa(annotations={_ROLE_ARN_ANNOTATION: oversized}))
    assert result.status == "FAIL"
    assert result.detail.startswith(f"Role ARN '{'x' * 157}...' is not a valid IAM role ARN")
    assert oversized not in result.detail


def test_sec056_ignores_malformed_service_account_objects() -> None:
    broken = [
        {"metadata": None},
        {"metadata": {"name": "x", "namespace": "prod", "annotations": "not-a-dict"}},
        {
            "metadata": {
                "name": "x",
                "namespace": "prod",
                "annotations": {_ROLE_ARN_ANNOTATION: 123},
            }
        },
    ]
    assert _check(broken) == []


# --- SEC-056: IAM role OIDC trust policy scope (iam_roles.json) ---


def _sub_statement(operator: str, sub: str, *, aud: str | None = "sts.amazonaws.com") -> dict:
    """Build a trust statement whose :sub condition uses ``operator`` and ``sub``."""
    condition: dict = {operator: {f"{_OIDC_PROVIDER}:sub": sub}}
    if aud is not None:
        # IAM allows one block per operator, so :aud joins :sub under the same operator.
        condition.setdefault("StringEquals", {})[f"{_OIDC_PROVIDER}:aud"] = aud
    return _trust_statement(Condition=condition)


def test_sec056_scoped_trust_policy_passes_and_unavailable_trust_data_is_stated() -> None:
    result = _one(_hardened(), [_role(_trust_statement())])
    assert result.status == "PASS"
    assert result.detail == "Trust policy is scoped to this ServiceAccount."

    no_data = _one(_hardened(), None)
    assert no_data.status == "PASS"
    assert no_data.detail == "Trust policy not evaluated: no iam_roles.json was supplied."

    other = f"arn:aws:iam::{_ACCOUNT}:role/other"
    missing_role = _one(_hardened(), [_role(_trust_statement(), arn=other)])
    assert missing_role.status == "PASS"
    assert (
        missing_role.detail == "Trust policy not evaluated: role is not present in iam_roles.json."
    )


def test_sec056_fails_when_oidc_trust_has_no_sub_condition() -> None:
    statement = _trust_statement()
    del statement["Condition"]["StringEquals"][f"{_OIDC_PROVIDER}:sub"]
    result = _one(_hardened(), [_role(statement)])
    assert result.status == "FAIL"
    assert (
        "Trust policy Allow statement 1 has no :sub condition, so every ServiceAccount on "
        "the cluster can assume the role." in result.detail
    )

    no_condition = _trust_statement()
    del no_condition["Condition"]
    result = _one(_hardened(), [_role(no_condition)])
    assert result.status == "FAIL"
    assert "has no :sub condition" in result.detail


@pytest.mark.parametrize(
    "provider",
    [
        _OIDC_PROVIDER,
        [
            _OIDC_PROVIDER,
            "arn:aws:iam::210987654321:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/OTHER",
        ],
    ],
)
def test_sec056_reads_string_or_list_federated_principals(provider: object) -> None:
    statement = _trust_statement(Principal={"Federated": provider})
    del statement["Condition"]["StringEquals"][f"{_OIDC_PROVIDER}:sub"]
    assert _one(_hardened(), [_role(statement)]).status == "FAIL"


@pytest.mark.parametrize(
    "principal",
    [
        pytest.param("*", id="bare-star"),
        pytest.param({"AWS": "*"}, id="aws-star"),
        pytest.param({"Federated": "*"}, id="federated-star"),
        pytest.param({"AWS": "arn:aws:iam::*:root"}, id="any-account-root"),
    ],
)
def test_sec056_fails_on_wildcard_principal_without_sub(principal: object) -> None:
    statement = _trust_statement(Principal=principal)
    del statement["Condition"]["StringEquals"][f"{_OIDC_PROVIDER}:sub"]
    result = _one(_hardened(), [_role(statement)])
    assert result.status == "FAIL"
    assert (
        "Trust policy Allow statement 1 has a wildcard Principal and no :sub condition."
        in result.detail
    )


def test_sec056_does_not_treat_account_scoped_principals_as_oidc_trust() -> None:
    statement = _trust_statement(Principal={"AWS": f"arn:aws:iam::{_ACCOUNT}:root"})
    del statement["Condition"]["StringEquals"][f"{_OIDC_PROVIDER}:sub"]
    result = _one(_hardened(), [_role(statement)])
    assert result.status == "WARN"
    assert ":sub condition" not in result.detail
    assert "does not allow subject" in result.detail


@pytest.mark.parametrize(
    "operator, sub",
    [
        pytest.param("StringLike", "system:serviceaccount:*:*", id="all-namespaces"),
        pytest.param("StringLike", "*", id="bare-star"),
        pytest.param("StringLike", "system:serviceaccount:*:s3-reader", id="any-namespace"),
        pytest.param(
            "StringLike", "system:serviceaccount:pr?d:s3-reader", id="namespace-question-mark"
        ),
        pytest.param("StringLike", "system:serviceaccount:*", id="namespace-prefix"),
        pytest.param("StringLikeIfExists", "system:serviceaccount:*:*", id="if-exists-operator"),
    ],
)
def test_sec056_fails_on_cluster_wide_sub_wildcard(operator: str, sub: str) -> None:
    result = _one(_hardened(), [_role(_sub_statement(operator, sub))])
    assert result.status == "FAIL"
    assert (
        "Trust policy Allow statement 1 scopes :sub with a cluster-wide wildcard." in result.detail
    )


def test_sec056_warns_when_sub_wildcards_inside_a_namespace() -> None:
    result = _one(
        _hardened(), [_role(_sub_statement("StringLike", "system:serviceaccount:prod:*"))]
    )
    assert result.status == "WARN"
    assert result.detail == (
        "Trust policy Allow statement 1 scopes :sub with the namespace-wide wildcard "
        "'system:serviceaccount:prod:*' instead of one ServiceAccount."
    )

    # A name pattern inside this namespace still matches more than this ServiceAccount.
    name_pattern = _sub_statement("StringLike", "system:serviceaccount:prod:s3-*")
    result = _one(_hardened(), [_role(name_pattern)])
    assert result.status == "WARN"
    assert "namespace-wide wildcard 'system:serviceaccount:prod:s3-*'" in result.detail
    assert "does not allow subject" not in result.detail

    # The same wildcard scoped to another namespace does not reach this ServiceAccount.
    other_namespace = _sub_statement("StringLike", "system:serviceaccount:dev:*")
    result = _one(_hardened(), [_role(other_namespace)])
    assert result.status == "WARN"
    assert "namespace-wide wildcard 'system:serviceaccount:dev:*'" in result.detail
    assert "does not allow subject" in result.detail


def test_sec056_exact_operators_do_not_expand_wildcards() -> None:
    # IAM StringEquals compares literally, so '*' names no real ServiceAccount.
    result = _one(_hardened(), [_role(_sub_statement("StringEquals", "system:serviceaccount:*:*"))])
    assert result.status == "WARN"
    assert result.detail == (
        "Trust policy does not allow subject 'system:serviceaccount:prod:s3-reader' "
        "to assume the role."
    )


def test_sec056_narrowest_operator_block_bounds_the_statement() -> None:
    statement = _trust_statement(
        Condition={
            "StringLike": {f"{_OIDC_PROVIDER}:sub": "system:serviceaccount:prod:*"},
            "StringEquals": {
                f"{_OIDC_PROVIDER}:aud": "sts.amazonaws.com",
                f"{_OIDC_PROVIDER}:sub": "system:serviceaccount:prod:s3-reader",
            },
        }
    )
    assert _one(_hardened(), [_role(statement)]).status == "PASS"


def test_sec056_warns_when_trust_policy_omits_or_wildcards_audience() -> None:
    result = _one(
        _hardened(),
        [_role(_sub_statement("StringEquals", "system:serviceaccount:prod:s3-reader", aud=None))],
    )
    assert result.status == "WARN"
    assert result.detail == "Trust policy Allow statement 1 has no :aud condition."

    wildcard_audience = _trust_statement(
        Condition={
            "StringLike": {
                f"{_OIDC_PROVIDER}:aud": "*",
                f"{_OIDC_PROVIDER}:sub": "system:serviceaccount:prod:s3-reader",
            },
        }
    )
    result = _one(_hardened(), [_role(wildcard_audience)])
    assert result.status == "WARN"
    assert result.detail == "Trust policy Allow statement 1 scopes :aud with a wildcard."


def test_sec056_warns_when_trust_policy_does_not_cover_this_service_account() -> None:
    statement = _sub_statement("StringEquals", "system:serviceaccount:prod:other-app")
    result = _one(_hardened(), [_role(statement)])
    assert result.status == "WARN"
    assert result.detail == (
        "Trust policy does not allow subject 'system:serviceaccount:prod:s3-reader' "
        "to assume the role."
    )


def test_sec056_ignores_deny_statements_and_non_oidc_trust() -> None:
    statements = [
        {"Effect": "Deny", "Principal": "*", "Action": "*"},
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        },
    ]
    result = _one(_hardened(), [_role(*statements, _trust_statement())])
    assert result.status == "PASS"
    assert result.detail == "Trust policy is scoped to this ServiceAccount."

    result = _one(_hardened(), [_role(*statements)])
    assert result.status == "WARN"
    assert result.detail.startswith("Trust policy does not allow subject")


def test_sec056_reads_a_single_statement_trust_policy() -> None:
    # IAM accepts a single Statement object in place of an array.
    single = {"Version": "2012-10-17", "Statement": _trust_statement()}
    role = _role()
    role["AssumeRolePolicyDocument"] = single
    assert _one(_hardened(), [role]).status == "PASS"

    # An unreadable statement never grants coverage and never crashes the scan.
    role["AssumeRolePolicyDocument"] = {"Version": "2012-10-17", "Statement": "not-a-list"}
    result = _one(_hardened(), [role])
    assert result.status == "WARN"
    assert result.detail.startswith("Trust policy does not allow subject")


def test_sec056_unreadable_role_entries_never_crash() -> None:
    result = _one(_hardened(), [{"RoleName": "x"}, None, "role"])
    assert result.status == "PASS"
    assert "role is not present in iam_roles.json" in result.detail


def test_sec056_lists_each_statement_and_outranks_annotation_warnings() -> None:
    everyone = _trust_statement(Principal="*")
    del everyone["Condition"]
    arn = f"arn:aws:iam::{_ACCOUNT}:role/ops-admin"
    role = _role(
        everyone,
        _sub_statement("StringLike", "system:serviceaccount:prod:*"),
        _sub_statement("StringEquals", "system:serviceaccount:prod:s3-reader", aud=None),
        arn=arn,
    )
    result = _one(_hardened(arn=arn), [role])
    assert result.status == "FAIL"
    assert result.detail == " ".join(
        [
            "Trust policy Allow statement 1 has a wildcard Principal and no :sub condition.",
            f"Role ARN '{arn}' matches an administrator naming pattern; "
            "review the role's attached policies.",
            "Trust policy Allow statement 2 scopes :sub with the namespace-wide wildcard "
            "'system:serviceaccount:prod:*' instead of one ServiceAccount.",
            "Trust policy Allow statement 3 has no :aud condition.",
        ]
    )


def test_sec056_multiple_service_accounts_each_get_one_result() -> None:
    results = _check(
        [_hardened(), _sa("default", "legacy"), _sa(annotations={})], [_role(_trust_statement())]
    )
    assert [(r.resource, r.status) for r in results] == [
        ("serviceaccount/prod/s3-reader", "PASS"),
        ("serviceaccount/legacy/default", "FAIL"),
    ]
    assert results[0].severity == "HIGH"
    assert results[0].category == "security"


# --- Collector and CLI wiring ---


def test_service_accounts_are_collected_live_but_optional_offline(tmp_path: Path) -> None:
    command = ("kubectl", "get", "serviceaccounts", "-A", "-o", "json")
    assert (SERVICE_ACCOUNTS_FILENAME, command) in LIVE_COMMANDS
    assert IAM_ROLES_FILENAME not in {filename for filename, _ in LIVE_COMMANDS}

    empty_list = json.dumps({"apiVersion": "v1", "kind": "List", "items": []})
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")
    snapshot = collect_dir(tmp_path)
    assert snapshot.service_accounts == []
    assert snapshot.iam_roles is None

    # A directory saved before ServiceAccount collection existed still scans; SEC-056 is skipped.
    (tmp_path / SERVICE_ACCOUNTS_FILENAME).unlink()
    snapshot = collect_dir(tmp_path)
    assert snapshot.service_accounts is None
    assert [r for r in run_security_checks(snapshot) if r.check_id == "SEC-056"] == []

    annotated = ClusterSnapshot(
        pods=[],
        nodes=[],
        namespaces=[],
        cluster_role_bindings=[],
        service_accounts=[_sa("default", "legacy")],
    )
    sec056 = [r for r in run_security_checks(annotated) if r.check_id == "SEC-056"]
    assert [(r.resource, r.status) for r in sec056] == [("serviceaccount/legacy/default", "FAIL")]


def test_iam_roles_file_accepts_list_roles_output_or_array_and_rejects_other_shapes(
    tmp_path: Path,
) -> None:
    empty_list = json.dumps({"items": []})
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")
    iam_path = tmp_path / IAM_ROLES_FILENAME

    role = _role(_trust_statement())
    for payload in ({"Roles": [role], "IsTruncated": False}, [role]):
        iam_path.write_text(json.dumps(payload), encoding="utf-8")
        assert collect_dir(tmp_path).iam_roles == [role]

    for invalid in (
        {},
        {"Roles": "x"},
        {"Roles": [role, 7]},
        {"Role": role},
        {"InstanceProfiles": []},
    ):
        iam_path.write_text(json.dumps(invalid), encoding="utf-8")
        with pytest.raises(ValueError, match="iam_roles.json"):
            collect_dir(tmp_path)

    role["AssumeRolePolicyDocument"] = "%7B%22Version%22%3A%222012-10-17%22%7D"
    iam_path.write_text(json.dumps({"Roles": [role]}), encoding="utf-8")
    with pytest.raises(ValueError, match="AssumeRolePolicyDocument"):
        collect_dir(tmp_path)

    iam_path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid JSON"):
        collect_dir(tmp_path)


def test_invalid_service_account_manifest_is_rejected(tmp_path: Path) -> None:
    empty_list = json.dumps({"items": []})
    for filename, _ in LIVE_COMMANDS:
        (tmp_path / filename).write_text(empty_list, encoding="utf-8")
    (tmp_path / SERVICE_ACCOUNTS_FILENAME).write_text('{"items": "nope"}', encoding="utf-8")
    with pytest.raises(ValueError, match="'items' must be a JSON array"):
        collect_dir(tmp_path)


# --- End to end through the CLI ---


def _sec056(results: list[dict]) -> dict[str, tuple[str, str]]:
    return {
        r["resource"]: (r["status"], r["detail"]) for r in results if r["check_id"] == "SEC-056"
    }


def _statuses(by_resource: dict[str, tuple[str, str]]) -> dict[str, str]:
    return {resource: status for resource, (status, _) in by_resource.items()}


def test_cli_reports_sec056_for_the_small_cluster_fixture() -> None:
    res = runner.invoke(
        app,
        ["scan", "--input-dir", str(FIXTURE_DIR), "--format", "json", "--min-score", "0"],
    )
    assert res.exit_code == 0
    by_resource = _sec056(json.loads(res.stdout)["results"])
    assert _statuses(by_resource) == {
        "serviceaccount/payments/api-server-sa": "PASS",
        "serviceaccount/payments/report-generator": "WARN",
        "serviceaccount/kube-system/aws-node": "WARN",
        "serviceaccount/legacy/debug-agent": "FAIL",
        "serviceaccount/legacy/default": "FAIL",
    }
    assert "cluster-wide wildcard" in by_resource["serviceaccount/legacy/default"][1]
    assert "not a valid IAM role ARN" in by_resource["serviceaccount/legacy/debug-agent"][1]
    assert (
        "scopes :sub with the namespace-wide wildcard 'system:serviceaccount:payments:*'"
        in by_resource["serviceaccount/payments/report-generator"][1]
    )

    table_res = runner.invoke(
        app,
        ["scan", "--input-dir", str(FIXTURE_DIR), "--format", "table", "--min-score", "0"],
    )
    assert table_res.exit_code == 0
    # Only FAIL and WARN results are listed as findings.
    assert table_res.stdout.count("SEC-056") == 4


def test_cli_skips_trust_evaluation_without_iam_roles_file(tmp_path: Path) -> None:
    snapshot_dir = tmp_path / "snapshot"
    snapshot_dir.mkdir()
    for path in FIXTURE_DIR.iterdir():
        if path.name != IAM_ROLES_FILENAME:
            shutil.copyfile(path, snapshot_dir / path.name)

    res = runner.invoke(
        app,
        ["scan", "--input-dir", str(snapshot_dir), "--format", "json", "--min-score", "0"],
    )
    assert res.exit_code == 0
    by_resource = _sec056(json.loads(res.stdout)["results"])
    assert _statuses(by_resource) == {
        "serviceaccount/payments/api-server-sa": "PASS",
        "serviceaccount/payments/report-generator": "PASS",
        "serviceaccount/kube-system/aws-node": "WARN",
        "serviceaccount/legacy/debug-agent": "FAIL",
        "serviceaccount/legacy/default": "FAIL",
    }
    assert (
        "no iam_roles.json was supplied" in by_resource["serviceaccount/payments/api-server-sa"][1]
    )
    assert ":sub" not in by_resource["serviceaccount/legacy/default"][1]


def test_html_scorecard_lists_sec056_findings_and_stays_self_contained(tmp_path: Path) -> None:
    report_path = tmp_path / "scorecard.html"
    res = runner.invoke(
        app,
        ["scan", "--input-dir", str(FIXTURE_DIR), "--output", str(report_path), "--min-score", "0"],
    )
    assert res.exit_code == 0
    html_text = report_path.read_text(encoding="utf-8")
    # One row in the Security check table plus one row per FAIL or WARN finding.
    assert html_text.count("SEC-056") == 5
    assert "serviceaccount/legacy/default" in html_text
    assert "serviceaccount/payments/report-generator" in html_text
    assert "<script" not in html_text.lower()
    assert "https://" not in html_text.lower()


def test_sec056_results_score_like_every_other_security_check() -> None:
    sec056 = [r for r in run_security_checks(collect_dir(FIXTURE_DIR)) if r.check_id == "SEC-056"]
    assert sorted(r.status for r in sec056) == ["FAIL", "FAIL", "PASS", "WARN", "WARN"]
    # HIGH weighs 3: one PASS earns 3, each WARN earns 1.5, each FAIL earns 0, of 15 possible.
    assert compute_score(sec056).overall_score == 40.0


def test_cli_table_survives_markup_shaped_annotations(tmp_path: Path) -> None:
    snapshot_dir = tmp_path / "snapshot"
    snapshot_dir.mkdir()
    for path in FIXTURE_DIR.iterdir():
        shutil.copyfile(path, snapshot_dir / path.name)
    manifest = json.loads((snapshot_dir / SERVICE_ACCOUNTS_FILENAME).read_text(encoding="utf-8"))
    hostile = "[/red][link=http://example.invalid]x[/link]"
    manifest["items"].append(_sa("markup", "legacy", {_ROLE_ARN_ANNOTATION: hostile}))
    (snapshot_dir / SERVICE_ACCOUNTS_FILENAME).write_text(json.dumps(manifest), encoding="utf-8")

    res = runner.invoke(
        app,
        ["scan", "--input-dir", str(snapshot_dir), "--format", "table", "--min-score", "0"],
    )
    assert res.exit_code == 0, res.output
    assert res.stdout.count("eks-pulse Overall Score:") == 1
    assert "serviceaccount/legacy/markup" in res.stdout
    assert "[/red]" in res.stdout

    res = runner.invoke(
        app,
        ["scan", "--input-dir", str(snapshot_dir), "--format", "json", "--min-score", "0"],
    )
    (detail,) = [
        r["detail"]
        for r in json.loads(res.stdout)["results"]
        if r["resource"] == "serviceaccount/legacy/markup"
    ]
    assert detail.startswith(f"Role ARN '{hostile}' is not a valid IAM role ARN")
