# eks-pulse

`eks-pulse` is a read-only Python 3.11+ CLI that scores Amazon EKS cluster manifests against core Kubernetes security best practices and Karpenter/Spot FinOps signals, producing a single self-contained HTML scorecard (with inline CSS, no scripts, no external assets, and no charts), JSON, or terminal table output. It works completely offline from saved JSON manifests and supports a `--min-score` gate (exit code `2`) for CI checks.

## Install

Requires Python 3.11 or newer.

```bash
uv venv
uv pip install -e '.[dev]'
```

Or install without development dependencies:

```bash
pip install .
```

## Offline Usage Example

Run against the included synthetic `tests/fixtures/small-cluster` manifests to generate a self-contained HTML scorecard:

```bash
eks-pulse scan --input-dir tests/fixtures/small-cluster --output /tmp/eks-pulse-report.html
echo exit=$?
```

Actual output from running `.venv/bin/eks-pulse scan --input-dir tests/fixtures/small-cluster --output /tmp/eks-pulse-report.html`:

```text
Overall score: 48.3% (10 PASS, 0 WARN, 11 FAIL)
Security: 50.0% | FinOps: 41.7%
Wrote html scorecard to /tmp/eks-pulse-report.html
exit=2
```

Actual output from running `.venv/bin/eks-pulse scan --input-dir tests/fixtures/small-cluster --format table`:

```text
eks-pulse Overall Score: 48.3% (10 PASS, 0 WARN, 11 FAIL) | Gate (80%): FAIL
                Category Summary
┏━━━━━━━━━━┳━━━━━━━┳━━━━━━┳━━━━━━┳━━━━━━┳━━━━━━━┓
┃ Category ┃ Score ┃ Pass ┃ Warn ┃ Fail ┃ Total ┃
┡━━━━━━━━━━╇━━━━━━━╇━━━━━━╇━━━━━━╇━━━━━━╇━━━━━━━┩
│ Security │ 50.0% │    8 │    0 │    8 │    16 │
│ FinOps   │ 41.7% │    2 │    0 │    3 │     5 │
└──────────┴───────┴──────┴──────┴──────┴───────┘
                                                Node Inventory
┏━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━┳━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┓
┃ Node                  ┃ Instance  ┃ NodePool  ┃ Kubelet             ┃ CPU % ┃ Mem % ┃ Hint                 ┃
┡━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━╇━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━┩
│ ip-10-0-1-10.ec2.int… │ m6i.large │ general   │ v1.31.2-eks-0000001 │ 25.0% │ 25.0% │ balanced             │
│ ip-10-0-2-20.ec2.int… │ m5.large  │ unmanaged │ v1.29.4-eks-0000001 │ 95.0% │ 92.8% │ overcommitted        │
│                       │           │           │                     │       │       │ (>90%); scale out or │
│                       │           │           │                     │       │       │ use larger instance  │
└───────────────────────┴───────────┴───────────┴─────────────────────┴───────┴───────┴──────────────────────┘
EC2 Spot Share: 50.0% (1/2 active instances)
                                                Findings (11)
┏━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Severity ┃ Check   ┃ Resource                              ┃ Detail                               ┃
┡━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ FAIL   │ CRITICAL │ SEC-001 │ legacy/debug-agent-fail/agent         │ Container sets                       │
│        │          │         │                                       │ securityContext.privileged=true.     │
│ FAIL   │ CRITICAL │ SEC-008 │ clusterrolebinding/dev-cluster-admin… │ ClusterRoleBinding grants            │
│        │          │         │                                       │ 'cluster-admin' to non-system        │
│        │          │         │                                       │ subject(s): User:contractor-example. │
│ FAIL   │ HIGH     │ FIN-003 │ node/ip-10-0-2-20.ec2.internal        │ Requested resources exceed 90% of    │
│        │          │         │                                       │ allocatable (CPU: 95.0%, memory:     │
│        │          │         │                                       │ 92.8%).                              │
│ FAIL   │ HIGH     │ SEC-002 │ legacy/debug-agent-fail               │ Pod enables host namespace sharing:  │
│        │          │         │                                       │ hostNetwork, hostPID.                │
│ FAIL   │ HIGH     │ SEC-003 │ legacy/debug-agent-fail/agent         │ Container does not set               │
│        │          │         │                                       │ runAsNonRoot=true or a non-zero      │
│        │          │         │                                       │ runAsUser.                           │
│ FAIL   │ HIGH     │ SEC-004 │ legacy/debug-agent-fail/agent         │ Container does not set               │
│        │          │         │                                       │ allowPrivilegeEscalation=false.      │
│ FAIL   │ MEDIUM   │ FIN-002 │ cluster/ec2-spot                      │ Spot instance share is 50.0% (1/2),  │
│        │          │         │                                       │ below the 60% threshold.             │
│ FAIL   │ MEDIUM   │ FIN-004 │ node/ip-10-0-2-20.ec2.internal        │ Kubelet version v1.29.4-eks-0000001  │
│        │          │         │                                       │ lags newest node minor v1.31 by 2    │
│        │          │         │                                       │ minor version(s).                    │
│ FAIL   │ MEDIUM   │ SEC-005 │ legacy/debug-agent-fail/agent         │ Container defines no                 │
│        │          │         │                                       │ resources.limits.                    │
│ FAIL   │ MEDIUM   │ SEC-006 │ legacy/debug-agent-fail               │ Pod uses the default ServiceAccount  │
│        │          │         │                                       │ without                              │
│        │          │         │                                       │ automountServiceAccountToken=false.  │
│ FAIL   │ MEDIUM   │ SEC-007 │ namespace/legacy                      │ Namespace is missing the             │
│        │          │         │                                       │ pod-security.kubernetes.io/enforce   │
│        │          │         │                                       │ label.                               │
└────────┴──────────┴─────────┴───────────────────────────────────────┴──────────────────────────────────────┘
exit=2
```

### CLI Options

```text
eks-pulse scan --input-dir DIR [--output report.html] [--format html|json|table] [--live] [--expect-karpenter] [--min-score 80]
```

Exit codes:

- `0`: scan completed and overall score is greater than or equal to `--min-score`
- `2`: scan completed (report still written if `--output` is set) and overall score is below `--min-score`
- `1`: invalid arguments, missing/unreadable manifests, invalid JSON, or `kubectl` failure in `--live` mode

## Live Collection (`--live`)

`src/eks_pulse/collect.py` (`collect_live()`) is the only code path that can touch a Kubernetes cluster. **It is strictly read-only**: it never creates, applies, patches, or deletes any resource, and it runs `kubectl` through `subprocess.run` with an explicit argument list and `shell=False`.

Exact commands executed by `collect_live()` (each saved as raw JSON):

1. `kubectl get pods -A -o json` -> `pods.json`
2. `kubectl get nodes -o json` -> `nodes.json`
3. `kubectl get namespaces -o json` -> `namespaces.json`
4. `kubectl get clusterrolebindings -o json` -> `clusterrolebindings.json`
5. `kubectl get serviceaccounts -A -o json` -> `serviceaccounts.json`

To include EC2 Spot share scoring in an offline snapshot directory, save AWS EC2 inventory alongside those files as `ec2_instances.json`:

```bash
aws ec2 describe-instances --output json > snapshot-dir/ec2_instances.json
```

To include `SEC-062` IRSA trust policy scoring, save the IAM roles named in ServiceAccount `eks.amazonaws.com/role-arn` annotations alongside those files as `iam_roles.json`. Accepted shapes are the output of `aws iam get-role --role-name NAME --output json` (one role), a `{"Roles": [...]}` document such as the output of `aws iam list-roles --output json`, or a bare JSON array of role records. A trust policy document may be a JSON object, a JSON string, or a URL-encoded JSON string. A role that is missing from the file, or whose trust policy cannot be decoded, is reported as `WARN` (not verified) together with the `aws iam get-role` command for that role.

Note: live cluster execution is verified in the test suite only by mocking `subprocess.run`; it has not been run against a live EKS cluster during build verification.

## Checks and Scoring

Each check result is weighted by severity (`CRITICAL=4`, `HIGH=3`, `MEDIUM=2`, `LOW=1`). `PASS` earns full weight, `WARN` earns half weight (`50%`), and `FAIL` earns zero weight.

| Check ID | Category | Severity | What It Checks |
| --- | --- | --- | --- |
| `SEC-001` | Security | `CRITICAL` | Container sets `securityContext.privileged: true` (covers regular, init, and ephemeral containers) |
| `SEC-002` | Security | `HIGH` | Pod sets `hostNetwork`, `hostPID`, or `hostIPC` to `true` |
| `SEC-003` | Security | `HIGH` | Container lacks `runAsNonRoot: true` or a positive `runAsUser` (inherits pod `securityContext`, fails explicit `runAsUser: 0`) |
| `SEC-004` | Security | `HIGH` | Container does not explicitly set `allowPrivilegeEscalation: false` |
| `SEC-005` | Security | `MEDIUM` | Container has no `resources.limits` (`FAIL` when empty; `WARN` when only CPU or memory limit is set) |
| `SEC-006` | Security | `MEDIUM` | Pod uses the `default` ServiceAccount without `automountServiceAccountToken: false` |
| `SEC-007` | Security | `MEDIUM` | Namespace is missing the `pod-security.kubernetes.io/enforce` label (`WARN` if set to `privileged`) |
| `SEC-008` | Security | `CRITICAL` | `ClusterRoleBinding` grants `cluster-admin` or `system:masters` to a non-system subject |
| `SEC-062` | Security | `HIGH` | IRSA role trust policy grants `sts:AssumeRoleWithWebIdentity` to an EKS OIDC provider without an exact `:sub` (`system:serviceaccount:<namespace>:<sa>`) or `:aud` condition, or with a wildcard subject (`FAIL` when any ServiceAccount in the cluster can assume the role; `WARN` for a namespace-wide `:sub` wildcard, a missing exact `:aud`, or a trust policy that could not be read) |
| `FIN-001` | FinOps | `MEDIUM` | No node carries a `karpenter.sh/nodepool` label when `--expect-karpenter` is enabled |
| `FIN-002` | FinOps | `MEDIUM` | Active EC2 Spot instance share is below the `60%` threshold (when `ec2_instances.json` is provided) |
| `FIN-003` | FinOps | `HIGH` | Node requested CPU or memory exceeds `90%` of `status.allocatable` |
| `FIN-004` | FinOps | `MEDIUM` | Node kubelet minor version lags the newest node in the cluster |

### IRSA trust policy example (`SEC-062`)

The synthetic `tests/fixtures/irsa-cluster` snapshot pairs IRSA-annotated ServiceAccounts with exported IAM roles:

```bash
eks-pulse scan --input-dir tests/fixtures/irsa-cluster --format json --min-score 0
```

Actual output from running that command (one of the two `FAIL` results; `SEC-062` also reports three `WARN` and one `PASS` result for this snapshot):

```text
{
  "check_id": "SEC-062",
  "severity": "HIGH",
  "resource": "serviceaccount/legacy/cluster-reader",
  "status": "FAIL",
  "detail": "IRSA role \"any-service-account\": \":sub\" StringLike \"system:serviceaccount:*:*\" matches any service account in the cluster; has no exact \":aud\" condition such as \"sts.amazonaws.com\". Use {\"StringEquals\": {\"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D46D319BCE2F3B14:sub\": \"system:serviceaccount:legacy:cluster-reader\", \"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D46D319BCE2F3B14:aud\": \"sts.amazonaws.com\"}}",
  "category": "security"
}
```

The `Use {...}` value is the least-privilege `Condition` for that ServiceAccount. Its keys name the OIDC provider from the role's own trust policy, because IAM evaluates a web identity token's `:sub` and `:aud` claims under the provider's full path (`oidc.eks.<region>.amazonaws.com/id/<id>`), not under the hostname alone. When the trust policy names no usable provider (for example, a wildcard `Federated` principal), the keys hold `<region>` and `<oidc-id>` placeholders; replace them with the `Federated` principal path of a working IRSA role for the same cluster.


## Limits

- **Static posture only**: `eks-pulse` evaluates point-in-time manifest snapshots. It does not observe runtime behavior, network traffic, audit logs, or admission controller decisions.
- **No Kubernetes API-server calls**: `eks-pulse` does not embed a Kubernetes client library or talk to the API server directly; `--live` only invokes the five read-only `kubectl get` commands listed above.
- **No AWS API calls**: `eks-pulse` never calls the AWS API, including in `--live` mode. EC2 Spot share and `SEC-062` IRSA trust policy scoring depend entirely on `ec2_instances.json` and `iam_roles.json` being present in `--input-dir`.
- **IRSA scope**: `SEC-062` evaluates only ServiceAccounts annotated with `eks.amazonaws.com/role-arn`, and only trust policy statements that allow `sts:AssumeRoleWithWebIdentity` from an EKS OIDC provider (`oidc.eks.<region>.amazonaws.com` or `oidc.eks.<region>.amazonaws.com.cn`) or a wildcard `Federated` principal. It checks `:sub` and `:aud` conditions only: it does not verify that the OIDC provider ID is pinned to this cluster, does not evaluate the role's permission policies, and does not cover EKS Pod Identity associations.
- **No vulnerability scanning**: `eks-pulse` does not inspect container images, OS packages, SBOMs, or CVE databases.
- **Kubelet data comes from the Node object**: kubelet version skew and allocatable capacity are read from `Node.status.nodeInfo.kubeletVersion` and `Node.status.allocatable`, not queried from kubelet endpoints.
- **Requests-based right-sizing hints**: node CPU and memory percentages compare active pod `resources.requests` against node `status.allocatable`, not real-time utilization metrics from Metrics Server or Prometheus.
- **Optional EC2 Spot data**: Spot share is only evaluated when an `ec2_instances.json` file from `aws ec2 describe-instances --output json` is present in `--input-dir`.

## License

Apache-2.0 — see [LICENSE](LICENSE).
