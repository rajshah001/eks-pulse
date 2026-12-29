# eks-pulse

`eks-pulse` is a read-only Python 3.11+ CLI that scores Amazon EKS cluster manifests against core Kubernetes security best practices, EKS control plane configuration, and Karpenter/Spot FinOps signals, producing a single self-contained HTML scorecard (with inline CSS, no scripts, no external assets, and no charts), JSON, or terminal table output. It works completely offline from saved JSON manifests and supports a `--min-score` gate (exit code `2`) for CI checks.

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

To include EC2 Spot share scoring in an offline snapshot directory, save AWS EC2 inventory alongside those files as `ec2_instances.json`:

```bash
aws ec2 describe-instances --output json > snapshot-dir/ec2_instances.json
```

To evaluate `SEC-058` (control plane logging and public API endpoint), save the EKS cluster configuration alongside those files as `cluster.json`:

```bash
aws eks describe-cluster --name <cluster-name> --output json > snapshot-dir/cluster.json
```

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
| `SEC-058` | Security | `HIGH` | EKS cluster's public API endpoint allows `0.0.0.0/0` (or `::/0`), or `audit` control plane logging is disabled (`WARN` when only `api`/`authenticator` logging is missing or the configuration cannot be determined; requires `cluster.json`) |
| `FIN-001` | FinOps | `MEDIUM` | No node carries a `karpenter.sh/nodepool` label when `--expect-karpenter` is enabled |
| `FIN-002` | FinOps | `MEDIUM` | Active EC2 Spot instance share is below the `60%` threshold (when `ec2_instances.json` is provided) |
| `FIN-003` | FinOps | `HIGH` | Node requested CPU or memory exceeds `90%` of `status.allocatable` |
| `FIN-004` | FinOps | `MEDIUM` | Node kubelet minor version lags the newest node in the cluster |

### `SEC-058`: Control Plane Logging and Public API Endpoint

`SEC-058` is evaluated only when `cluster.json` is present; without it the check is skipped and does not affect the score. It passes only when both the endpoint and the logging configuration are healthy:

| Status | Condition |
| --- | --- |
| `FAIL` | `resourcesVpcConfig.endpointPublicAccess` is `true` and `publicAccessCidrs` contains a CIDR block covering the entire address space (`0.0.0.0/0`, or `::/0` on dual-stack IPv6 clusters), or the `audit` control plane log type is disabled |
| `WARN` | `audit` logging is enabled but `api` or `authenticator` logging is disabled, or the endpoint or logging configuration is missing or unparseable |
| `PASS` | The public endpoint is disabled or limited to specific CIDR blocks, and `api`, `audit`, and `authenticator` logging are all enabled |

`publicAccessCidrs` is ignored when `endpointPublicAccess` is `false`, because EKS does not apply it to the private endpoint, so a leftover `0.0.0.0/0` on a private-only cluster is not treated as an exposure. An indeterminate configuration never passes: on its own it yields `WARN`, with a detail naming what could not be determined.

Severity `HIGH` follows AWS Security Hub, which rates a publicly accessible EKS cluster endpoint as High. `SEC-058` is deliberately narrower than that control: a public endpoint limited to specific CIDR blocks passes here. Requiring `audit` logging mirrors Security Hub's audit-logging control (rated Medium), which treats `audit` as the required log type.

Actual output from running `.venv/bin/eks-pulse scan --input-dir tests/fixtures/eks-cluster --format table`. The fixture is a synthetic `aws eks describe-cluster` response modeling a cluster created with EKS defaults (public endpoint open to `0.0.0.0/0`, no control plane logs exported), alongside empty Kubernetes manifests:

```text
eks-pulse Overall Score: 0.0% (0 PASS, 0 WARN, 1 FAIL) | Gate (80%): FAIL
                Category Summary
┏━━━━━━━━━━┳━━━━━━━┳━━━━━━┳━━━━━━┳━━━━━━┳━━━━━━━┓
┃ Category ┃ Score ┃ Pass ┃ Warn ┃ Fail ┃ Total ┃
┡━━━━━━━━━━╇━━━━━━━╇━━━━━━╇━━━━━━╇━━━━━━╇━━━━━━━┩
│ Security │  0.0% │    0 │    0 │    1 │     1 │
└──────────┴───────┴──────┴──────┴──────┴───────┘
                                                 Findings (1)
┏━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Status ┃ Severity ┃ Check   ┃ Resource               ┃ Detail                                              ┃
┡━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ FAIL   │ HIGH     │ SEC-058 │ cluster/prod-us-east-1 │ Public API endpoint is unrestricted                 │
│        │          │         │                        │ (publicAccessCidrs: 0.0.0.0/0). Control plane       │
│        │          │         │                        │ logging is disabled for: api, audit, authenticator. │
└────────┴──────────┴─────────┴────────────────────────┴─────────────────────────────────────────────────────┘
exit=2
```

The `tests/fixtures/eks-describe-cluster` directory holds the other `aws eks describe-cluster` responses used by the tests, covering restricted and private endpoints, a dual-stack IPv6 cluster, partial logging, and a cluster that is still being created. All of these responses are synthetic, modeled on the documented `DescribeCluster` output; the check has not been run against a live EKS cluster during build verification.

#### Remediation

Both fixes use `aws eks update-cluster-config`. Each update is asynchronous; track it with `aws eks describe-update --name <cluster-name> --update-id <id>` until the status is `Successful`.

Enable control plane logging (CloudWatch Logs ingestion and storage charges apply, and EKS needs up to five free IP addresses in each cluster subnet for the update):

```bash
aws eks update-cluster-config --name <cluster-name> \
    --logging '{"clusterLogging":[{"types":["api","audit","authenticator"],"enabled":true}]}'
```

`--logging` describes the complete desired log configuration, so add `"controllerManager"` and `"scheduler"` to `types` if you also want those logs.

Limit or disable the public API endpoint:

```bash
# Keep the public endpoint, but limit it to trusted CIDR blocks
aws eks update-cluster-config --name <cluster-name> \
    --resources-vpc-config '{"endpointPublicAccess":true,"endpointPrivateAccess":true,"publicAccessCidrs":["203.0.113.0/24"]}'

# Or disable the public endpoint entirely (private access must then be enabled)
aws eks update-cluster-config --name <cluster-name> \
    --resources-vpc-config endpointPublicAccess=false,endpointPrivateAccess=true
```

- Before disabling public access, confirm you can reach the API server from within the VPC or a connected network; otherwise `kubectl` loses access.
- If you keep the public endpoint with private access disabled, the CIDR blocks must include the addresses your nodes and Fargate Pods use to reach it.

Terraform equivalent for `aws_eks_cluster`:

```hcl
resource "aws_eks_cluster" "example" {
  # ...
  enabled_cluster_log_types = ["api", "audit", "authenticator"]

  vpc_config {
    endpoint_public_access  = false # defaults to true
    endpoint_private_access = true  # defaults to false
    # Alternatively keep public access and set the allow list explicitly:
    # endpoint_public_access = true
    # public_access_cidrs    = ["203.0.113.0/24"] # EKS defaults to ["0.0.0.0/0"] when omitted
    subnet_ids = [/* ... */]
  }
}
```

Terraform only detects drift in `public_access_cidrs` when the argument is present, so set it explicitly if the public endpoint stays enabled.

References:

- [Amazon EKS User Guide: Cluster API server endpoint](https://docs.aws.amazon.com/eks/latest/userguide/cluster-endpoint.html)
- [Amazon EKS User Guide: Send control plane logs to CloudWatch Logs](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html)
- [AWS CLI reference: `eks update-cluster-config`](https://docs.aws.amazon.com/cli/latest/reference/eks/update-cluster-config.html)
- [AWS Security Hub CSPM controls for Amazon EKS](https://docs.aws.amazon.com/securityhub/latest/userguide/eks-controls.html)
- [Terraform: `aws_eks_cluster`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/eks_cluster)

## Limits

- **Static posture only**: `eks-pulse` evaluates point-in-time manifest snapshots. It does not observe runtime behavior, network traffic, audit logs, or admission controller decisions.
- **No Kubernetes API-server calls**: `eks-pulse` does not embed a Kubernetes client library or talk to the API server directly; `--live` only invokes the four read-only `kubectl get` commands listed above.
- **No vulnerability scanning**: `eks-pulse` does not inspect container images, OS packages, SBOMs, or CVE databases.
- **Kubelet data comes from the Node object**: kubelet version skew and allocatable capacity are read from `Node.status.nodeInfo.kubeletVersion` and `Node.status.allocatable`, not queried from kubelet endpoints.
- **Requests-based right-sizing hints**: node CPU and memory percentages compare active pod `resources.requests` against node `status.allocatable`, not real-time utilization metrics from Metrics Server or Prometheus.
- **Optional EC2 Spot data**: Spot share is only evaluated when an `ec2_instances.json` file from `aws ec2 describe-instances --output json` is present in `--input-dir`.
- **Optional EKS control plane data**: `SEC-058` is only evaluated when a `cluster.json` file from `aws eks describe-cluster --output json` is present in `--input-dir`, and `--live` never calls AWS APIs. The check reads the reported configuration only; it does not confirm that logs are reaching CloudWatch Logs or that the endpoint is unreachable from the internet.

## License

Apache-2.0 — see [LICENSE](LICENSE).
