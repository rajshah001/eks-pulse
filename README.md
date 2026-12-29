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
Overall score: 46.6% (11 PASS, 2 WARN, 13 FAIL)
Security: 47.5% | FinOps: 41.7%
Wrote html scorecard to /tmp/eks-pulse-report.html
exit=2
```

Actual output from running `.venv/bin/eks-pulse scan --input-dir tests/fixtures/small-cluster --format table`:

```text
eks-pulse Overall Score: 46.6% (11 PASS, 2 WARN, 13 FAIL) | Gate (80%): FAIL
                Category Summary
┏━━━━━━━━━━┳━━━━━━━┳━━━━━━┳━━━━━━┳━━━━━━┳━━━━━━━┓
┃ Category ┃ Score ┃ Pass ┃ Warn ┃ Fail ┃ Total ┃
┡━━━━━━━━━━╇━━━━━━━╇━━━━━━╇━━━━━━╇━━━━━━╇━━━━━━━┩
│ Security │ 47.5% │    9 │    2 │   10 │    21 │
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
                                                Findings (15)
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
│ FAIL   │ HIGH     │ SEC-056 │ serviceaccount/legacy/debug-agent     │ Role ARN                             │
│        │          │         │                                       │ 'arn:aws:iam::111122223333:policy/d… │
│        │          │         │                                       │ is not a valid IAM role ARN accepted │
│        │          │         │                                       │ by the EKS pod identity webhook.     │
│ FAIL   │ HIGH     │ SEC-056 │ serviceaccount/legacy/default         │ Namespace default ServiceAccount is  │
│        │          │         │                                       │ bound to IAM role                    │
│        │          │         │                                       │ 'arn:aws:iam::111122223333:role/leg… │
│        │          │         │                                       │ every Pod that does not select a     │
│        │          │         │                                       │ dedicated Service...                 │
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
│ WARN   │ HIGH     │ SEC-056 │ serviceaccount/kube-system/aws-node   │ ServiceAccount does not set          │
│        │          │         │                                       │ eks.amazonaws.com/sts-regional-endp… │
│        │          │         │                                       │ the STS endpoint depends on the pod  │
│        │          │         │                                       │ identity webhook default.            │
│ WARN   │ HIGH     │ SEC-056 │ serviceaccount/payments/report-gener… │ Trust policy Allow statement 1       │
│        │          │         │                                       │ scopes :sub with the namespace-wide  │
│        │          │         │                                       │ wildcard                             │
│        │          │         │                                       │ 'system:serviceaccount:payments:*'   │
│        │          │         │                                       │ instead of one ServiceAccount.       │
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

`serviceaccounts.json` is required in a live scan but optional in an offline snapshot directory: a directory saved before ServiceAccount collection existed still scans, and `SEC-056` is skipped. A file that is present but is not a valid Kubernetes list fails the scan.

To audit the OIDC trust policy of each IRSA role (`SEC-056`), save the account's IAM roles alongside those files as `iam_roles.json`. `eks-pulse` never calls AWS APIs itself.

```bash
aws iam list-roles --output json > snapshot-dir/iam_roles.json
```

Without `iam_roles.json`, `SEC-056` still evaluates the ServiceAccount annotations and states that the trust policy was not evaluated. A role the file does not list, such as a role in another AWS account, is reported the same way.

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
| `SEC-056` | Security | `HIGH` | ServiceAccount annotated with `eks.amazonaws.com/role-arn` is the namespace `default` ServiceAccount, or its role ARN is malformed or contains a wildcard (`FAIL`); admin-named role ARN, or `eks.amazonaws.com/sts-regional-endpoints` not set to `true` (`WARN`). With `iam_roles.json`: trust policy has a wildcard principal, no `:sub` condition, or a cluster-wide `:sub` wildcard (`FAIL`); namespace-wide `:sub` wildcard, missing or wildcard `:aud` condition, or trust policy that does not list the ServiceAccount (`WARN`) |
| `FIN-001` | FinOps | `MEDIUM` | No node carries a `karpenter.sh/nodepool` label when `--expect-karpenter` is enabled |
| `FIN-002` | FinOps | `MEDIUM` | Active EC2 Spot instance share is below the `60%` threshold (when `ec2_instances.json` is provided) |
| `FIN-003` | FinOps | `HIGH` | Node requested CPU or memory exceeds `90%` of `status.allocatable` |
| `FIN-004` | FinOps | `MEDIUM` | Node kubelet minor version lags the newest node in the cluster |

`SEC-056` evaluates only ServiceAccounts that carry `eks.amazonaws.com/role-arn`, so a cluster that does not use IRSA gets no results. To remediate its findings:

- **`default` ServiceAccount bound to a role**: create a dedicated ServiceAccount for the workload and remove the annotation from `default`, which every Pod without a `serviceAccountName` inherits.
- **Malformed or wildcard role ARN**: annotate with the role ARN itself (`arn:<partition>:iam::<12-digit account>:role/<path>/<name>`), not a policy ARN, a bare role name, or `*`. The EKS pod identity webhook checks the annotation against exactly that shape and logs `arn is invalid` for anything else, so the Pod cannot assume the intended role and, when EC2 instance metadata is reachable, uses the node instance profile instead.
- **Admin-named role ARN**: replace the role with one that grants only the permissions the workload needs. The finding is a name heuristic; review the role's policies.
- **Regional STS endpoint**: set `eks.amazonaws.com/sts-regional-endpoints: "true"`, or remove a `false` or invalid value.
- **Unscoped role trust policy**: in the role's trust policy, keep `Federated` on the cluster's OIDC provider and add `StringEquals` conditions on that provider's `:sub` (`system:serviceaccount:<namespace>:<serviceaccount>`) and `:aud` (`sts.amazonaws.com`).

## Limits

- **Static posture only**: `eks-pulse` evaluates point-in-time manifest snapshots. It does not observe runtime behavior, network traffic, audit logs, or admission controller decisions.
- **No Kubernetes API-server calls**: `eks-pulse` does not embed a Kubernetes client library or talk to the API server directly; `--live` only invokes the five read-only `kubectl get` commands listed above.
- **No vulnerability scanning**: `eks-pulse` does not inspect container images, OS packages, SBOMs, or CVE databases.
- **Kubelet data comes from the Node object**: kubelet version skew and allocatable capacity are read from `Node.status.nodeInfo.kubeletVersion` and `Node.status.allocatable`, not queried from kubelet endpoints.
- **Requests-based right-sizing hints**: node CPU and memory percentages compare active pod `resources.requests` against node `status.allocatable`, not real-time utilization metrics from Metrics Server or Prometheus.
- **Optional EC2 Spot data**: Spot share is only evaluated when an `ec2_instances.json` file from `aws ec2 describe-instances --output json` is present in `--input-dir`.
- **IRSA scope is static**: `SEC-056` reads the saved `role-arn` and `sts-regional-endpoints` ServiceAccount annotations and the trust policies in `iam_roles.json`. It does not read the `eks.amazonaws.com/audience` or `token-expiration` annotations, Pod-level annotations, the pod identity webhook's flags or ConfigMap, role permission policies, or roles missing from `iam_roles.json`. An absent `sts-regional-endpoints` annotation is a `WARN` because the endpoint then follows the webhook default, which is regional on EKS-managed clusters. A bare role name is valid only when the webhook runs with `--compose-role-arn`, which `eks-pulse` cannot see, so it is reported as malformed. Trust-policy evaluation covers exact operators such as `StringEquals` and pattern operators such as `StringLike`; it does not model negated operators.

## License

Apache-2.0 — see [LICENSE](LICENSE).
