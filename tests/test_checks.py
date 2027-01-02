"""Unit tests for Kubernetes security checks and name sanitizing helpers."""

from __future__ import annotations

from eks_pulse.checks import (
    CHECK_DESCRIPTIONS,
    CHECK_REMEDIATIONS,
    build_network_policy_remediation,
    check_allow_privilege_escalation,
    check_cluster_admin_bindings,
    check_default_service_account,
    check_host_namespaces,
    check_namespace_pod_security,
    check_network_policy_imds,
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


# --- SEC-066: NetworkPolicy coverage and AWS IMDS egress protection ---


def _ns(name: str) -> dict:
    return {"metadata": {"name": name}}


def _netpol(name: str, namespace: str, spec: dict) -> dict:
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def _aws_node_pod(
    name: str = "aws-node-1",
    *,
    policy_agent: bool = False,
    enable_env: str | None = None,
    enforcing_mode: str | None = None,
) -> dict:
    aws_node_ctr: dict = {"name": "aws-node", "image": "example.invalid/amazon-k8s-cni:v1.18.3"}
    if enable_env is not None:
        aws_node_ctr["env"] = [{"name": "ENABLE_NETWORK_POLICY", "value": enable_env}]
    containers = [aws_node_ctr]
    if policy_agent:
        agent_ctr: dict = {
            "name": "aws-network-policy-agent",
            "image": "example.invalid/amazon-k8s-cni-network-policy-agent:v1.1.3",
        }
        if enforcing_mode is not None:
            agent_ctr["env"] = [{"name": "NETWORK_POLICY_ENFORCING_MODE", "value": enforcing_mode}]
        containers.append(agent_ctr)
    return {
        "metadata": {
            "name": name,
            "namespace": "kube-system",
            "labels": {"k8s-app": "aws-node"},
        },
        "spec": {"containers": containers},
        "status": {"phase": "Running"},
    }


def test_sec066_registered_in_catalog_and_remediations() -> None:
    assert "SEC-066" in CHECK_DESCRIPTIONS
    category, severity, desc = CHECK_DESCRIPTIONS["SEC-066"]
    assert category == "security"
    assert severity == "HIGH"
    assert "169.254.169.254/32" in desc
    assert "SEC-066" in CHECK_REMEDIATIONS
    assert "169.254.169.254/32" in CHECK_REMEDIATIONS["SEC-066"]


def test_sec066_none_network_policies_returns_empty() -> None:
    results = check_network_policy_imds(
        [_ns("prod")],
        [_pod("web", namespace="prod")],
        None,
    )
    assert results == []


def test_sec066_core_outcomes_and_skipped_namespaces() -> None:
    namespaces = [
        _ns("kube-system"),
        _ns("kube-public"),
        _ns("kube-node-lease"),
        _ns("empty-ns"),
        _ns("terminal-only-ns"),
        _ns("no-netpol-ns"),
        _ns("ingress-only-ns"),
        _ns("open-imds-ns"),
        _ns("egress-only-ns"),
        _ns("hardened-ns"),
    ]
    pods = [
        _pod("coredns", namespace="kube-system"),
        _pod("lease-helper", namespace="kube-node-lease"),
        {
            "metadata": {"name": "done-job", "namespace": "terminal-only-ns"},
            "spec": {},
            "status": {"phase": "Succeeded"},
        },
        _pod("api", namespace="no-netpol-ns"),
        _pod("web", namespace="ingress-only-ns"),
        _pod("worker", namespace="open-imds-ns"),
        _pod("batch", namespace="egress-only-ns"),
        _pod("payments", namespace="hardened-ns"),
    ]
    policies = [
        _netpol(
            "deny-ingress",
            "ingress-only-ns",
            {"podSelector": {}, "policyTypes": ["Ingress"]},
        ),
        _netpol(
            "deny-all",
            "open-imds-ns",
            {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
        ),
        _netpol(
            "allow-all-egress",
            "open-imds-ns",
            {
                "podSelector": {},
                "policyTypes": ["Egress"],
                "egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
            },
        ),
        _netpol(
            "egress-imds-blocked",
            "egress-only-ns",
            {
                "podSelector": {},
                "policyTypes": ["Egress"],
                "egress": [
                    {
                        "to": [
                            {
                                "ipBlock": {
                                    "cidr": "0.0.0.0/0",
                                    "except": ["169.254.169.254/32"],
                                }
                            }
                        ]
                    }
                ],
            },
        ),
        _netpol(
            "deny-all",
            "hardened-ns",
            {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
        ),
        _netpol(
            "allow-egress-no-imds",
            "hardened-ns",
            {
                "podSelector": {},
                "policyTypes": ["Egress"],
                "egress": [
                    {
                        "to": [
                            {
                                "ipBlock": {
                                    "cidr": "0.0.0.0/0",
                                    "except": ["169.254.169.254/32"],
                                }
                            }
                        ]
                    }
                ],
            },
        ),
    ]

    results = check_network_policy_imds(namespaces, pods, policies)
    by_res = {r.resource: r for r in results}

    assert set(by_res) == {
        "namespace/no-netpol-ns",
        "namespace/ingress-only-ns",
        "namespace/open-imds-ns",
        "namespace/egress-only-ns",
        "namespace/hardened-ns",
    }

    assert by_res["namespace/no-netpol-ns"].status == "FAIL"
    assert by_res["namespace/no-netpol-ns"].severity == "HIGH"
    assert by_res["namespace/no-netpol-ns"].remediation is not None
    assert "namespace: no-netpol-ns" in by_res["namespace/no-netpol-ns"].remediation

    assert by_res["namespace/ingress-only-ns"].status == "FAIL"
    assert "default-deny Egress" in by_res["namespace/ingress-only-ns"].detail
    assert by_res["namespace/ingress-only-ns"].remediation is not None

    assert by_res["namespace/open-imds-ns"].status == "FAIL"
    assert "allow-all-egress" in by_res["namespace/open-imds-ns"].detail
    assert by_res["namespace/open-imds-ns"].remediation is not None

    assert by_res["namespace/egress-only-ns"].status == "WARN"
    assert "default-deny Ingress" in by_res["namespace/egress-only-ns"].detail
    assert by_res["namespace/egress-only-ns"].remediation is not None

    assert by_res["namespace/hardened-ns"].status == "PASS"
    assert by_res["namespace/hardened-ns"].remediation is None


def test_sec066_imds_cidr_port_selector_and_ipv6_edge_cases() -> None:
    def _eval(policies: list[dict]) -> list:
        return check_network_policy_imds([_ns("app")], [_pod("p", namespace="app")], policies)

    default_deny = _netpol(
        "deny-all",
        "app",
        {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
    )

    # Link-local 169.254.0.0/16 without except -> FAIL
    res = _eval(
        [
            default_deny,
            _netpol(
                "link-local",
                "app",
                {
                    "podSelector": {"matchLabels": {"role": "api"}},
                    "policyTypes": ["Egress"],
                    "egress": [{"to": [{"ipBlock": {"cidr": "169.254.0.0/16"}}]}],
                },
            ),
        ]
    )
    assert res[0].status == "FAIL"

    # 0.0.0.0/0 with link-local /16 except covers IMDS -> PASS
    res = _eval(
        [
            default_deny,
            _netpol(
                "except-link-local",
                "app",
                {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": [
                        {"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["169.254.0.0/16"]}}]}
                    ],
                },
            ),
        ]
    )
    assert res[0].status == "PASS"

    # Wrong except CIDR (10.0.0.0/8) still exposes IMDS -> FAIL
    res = _eval(
        [
            default_deny,
            _netpol(
                "wrong-except",
                "app",
                {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": [
                        {"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}}]}
                    ],
                },
            ),
        ]
    )
    assert res[0].status == "FAIL"

    # Port range covering TCP/80 (1..1024) on 0.0.0.0/0 without except -> FAIL
    res = _eval(
        [
            default_deny,
            _netpol(
                "port-range-80",
                "app",
                {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": [
                        {
                            "to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}],
                            "ports": [{"protocol": "TCP", "port": 1, "endPort": 1024}],
                        }
                    ],
                },
            ),
        ]
    )
    assert res[0].status == "FAIL"

    # 0.0.0.0/0 restricted to TCP/443 only (no except) -> WARN (defense-in-depth)
    res = _eval(
        [
            default_deny,
            _netpol(
                "https-only",
                "app",
                {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": [
                        {
                            "to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}],
                            "ports": [{"protocol": "TCP", "port": 443}],
                        }
                    ],
                },
            ),
        ]
    )
    assert res[0].status == "WARN"

    # DNS-only rule (UDP/53 & TCP/53 with omitted 'to') does not expose IMDS -> PASS
    res = _eval(
        [
            default_deny,
            _netpol(
                "allow-dns",
                "app",
                {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": [
                        {
                            "ports": [
                                {"protocol": "UDP", "port": 53},
                                {"protocol": "TCP", "port": 53},
                            ]
                        }
                    ],
                },
            ),
        ]
    )
    assert res[0].status == "PASS"

    # Blank allow-all egress rule ({}) exposes IMDS -> FAIL
    res = _eval(
        [
            default_deny,
            _netpol(
                "allow-any",
                "app",
                {"podSelector": {}, "policyTypes": ["Egress"], "egress": [{}]},
            ),
        ]
    )
    assert res[0].status == "FAIL"

    # Blank allow-all ingress rule ({}) neutralizes default-deny Ingress -> WARN
    res = _eval(
        [
            default_deny,
            _netpol(
                "allow-all-ingress",
                "app",
                {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]},
            ),
        ]
    )
    assert res[0].status == "WARN"

    # IPv6 ::/0 without fd00:ec2::254/128 except -> FAIL (with IPv6 remediation)
    res = _eval(
        [
            default_deny,
            _netpol(
                "ipv6-open",
                "app",
                {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": [{"to": [{"ipBlock": {"cidr": "::/0"}}]}],
                },
            ),
        ]
    )
    assert res[0].status == "FAIL"
    assert res[0].remediation is not None
    assert "fd00:ec2::254/128" in res[0].remediation

    # IPv6 ::/0 with fd00:ec2::254/128 excluded -> PASS
    res = _eval(
        [
            default_deny,
            _netpol(
                "ipv6-safe",
                "app",
                {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": [
                        {"to": [{"ipBlock": {"cidr": "::/0", "except": ["fd00:ec2::254/128"]}}]}
                    ],
                },
            ),
        ]
    )
    assert res[0].status == "PASS"

    # Omitted policyTypes with egress: [] implies Ingress + Egress -> PASS
    res = _eval([_netpol("implicit-both", "app", {"podSelector": {}, "egress": []})])
    assert res[0].status == "PASS"

    # Omitted policyTypes without egress implies Ingress only -> FAIL
    res = _eval([_netpol("implicit-ingress", "app", {"podSelector": {}})])
    assert res[0].status == "FAIL"

    # Malformed CIDR does not raise
    res = _eval(
        [
            default_deny,
            _netpol(
                "bad-cidr",
                "app",
                {
                    "podSelector": {},
                    "policyTypes": ["Egress"],
                    "egress": [{"to": [{"ipBlock": {"cidr": "not-a-cidr"}}]}],
                },
            ),
        ]
    )
    assert res[0].status == "PASS"


def test_sec066_vpc_cni_enforcement_readiness_signals() -> None:
    ns = [_ns("kube-system"), _ns("payments")]
    hardened_policy = [
        _netpol("deny-all", "payments", {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]})
    ]

    # aws-node with policy agent + strict mode -> PASS noting VPC CNI enabled
    enabled_res = check_network_policy_imds(
        ns,
        [
            _aws_node_pod(policy_agent=True, enable_env="true", enforcing_mode="strict"),
            _pod("api", namespace="payments"),
        ],
        hardened_policy,
    )
    assert len(enabled_res) == 1
    assert enabled_res[0].status == "PASS"
    assert "VPC CNI network policy enforcement enabled (strict mode)" in enabled_res[0].detail

    # aws-node WITHOUT policy agent / ENABLE_NETWORK_POLICY -> downgrades to WARN
    disabled_res = check_network_policy_imds(
        ns,
        [_aws_node_pod(policy_agent=False), _pod("api", namespace="payments")],
        hardened_policy,
    )
    assert len(disabled_res) == 1
    assert disabled_res[0].status == "WARN"
    assert "will not be enforced" in disabled_res[0].detail
    assert disabled_res[0].remediation is not None
    assert "enableNetworkPolicy" in disabled_res[0].remediation

    # Calico alongside aws-node without policy agent -> PASS (Calico enforces policies)
    calico_pod = {
        "metadata": {
            "name": "calico-node-xyz",
            "namespace": "kube-system",
            "labels": {"k8s-app": "calico-node"},
        },
        "spec": {"containers": [{"name": "calico-node"}]},
        "status": {"phase": "Running"},
    }
    calico_res = check_network_policy_imds(
        ns,
        [_aws_node_pod(policy_agent=False), calico_pod, _pod("api", namespace="payments")],
        hardened_policy,
    )
    assert calico_res[0].status == "PASS"
    assert "Calico" in calico_res[0].detail

    # EKS describe-addon cluster_metadata JSON string
    addon_enabled = {
        "addon": {
            "addonName": "vpc-cni",
            "configurationValues": '{"enableNetworkPolicy": "true"}',
        }
    }
    addon_disabled = {
        "addon": {
            "addonName": "vpc-cni",
            "configurationValues": '{"enableNetworkPolicy": "false"}',
        }
    }
    meta_pass = check_network_policy_imds(
        [_ns("payments")],
        [_pod("api", namespace="payments")],
        hardened_policy,
        cluster_metadata=addon_enabled,
    )
    assert meta_pass[0].status == "PASS"
    assert "VPC CNI network policy enforcement enabled" in meta_pass[0].detail

    meta_warn = check_network_policy_imds(
        [_ns("payments")],
        [_pod("api", namespace="payments")],
        hardened_policy,
        cluster_metadata=addon_disabled,
    )
    assert meta_warn[0].status == "WARN"
    assert "disabled in cluster metadata" in meta_warn[0].detail


def test_sec066_configurable_system_and_target_namespaces() -> None:
    namespaces = [_ns("kube-system"), _ns("istio-system"), _ns("payments")]
    pods = [
        _pod("coredns", namespace="kube-system"),
        _pod("istiod", namespace="istio-system"),
        _pod("api", namespace="payments"),
    ]

    # Custom system_namespaces excludes istio-system
    custom_excluded = check_network_policy_imds(
        namespaces,
        pods,
        [],
        system_namespaces={"kube-system", "istio-system"},
    )
    assert [r.resource for r in custom_excluded] == ["namespace/payments"]

    # Explicit target_namespaces can audit kube-system directly
    targeted = check_network_policy_imds(
        namespaces,
        pods,
        [],
        target_namespaces={"kube-system"},
    )
    assert [r.resource for r in targeted] == ["namespace/kube-system"]
    assert targeted[0].status == "FAIL"


def test_sec066_remediation_sanitizes_namespace_and_has_no_urls() -> None:
    snippet = build_network_policy_remediation("evil\n  injected: true")
    assert "\n  injected" not in snippet
    assert "namespace: evil_injected:_true" in snippet
    assert "podSelector: {}" in snippet
    assert "169.254.169.254/32" in snippet
    assert "http://" not in snippet.lower()
    assert "https://" not in snippet.lower()
