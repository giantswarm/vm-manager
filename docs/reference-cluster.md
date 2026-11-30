# The reference cluster

`e2e/kubernetes_cluster_test.go` (`TestKubernetesCluster`) bootstraps a cluster on vm-manager's nodes the
way CAPI's kubeadm bootstrap provider does: Ignition user-data that writes a kubeadm configuration and runs
`kubeadm init` or `kubeadm join` once. That configuration is the reference for the cluster templates that
create clusters on these nodes. Beyond kubeadm's defaults it sets what this page lists, and the e2e checks
each on the running cluster (`e2e/reference_cluster_test.go`).

## API server

| Setting | kubeadm `ClusterConfiguration.apiServer` | Checked by the e2e |
|---|---|---|
| Anonymous requests only to the health endpoints | `extraArgs: authentication-config` with `anonymous.conditions` `/livez`, `/readyz`, `/healthz`, the file as an `extraVolume` | `/livez`, `/readyz`, `/healthz` answer 200 to a request without credentials; `/version`, `/api`, `/apis`, `/metrics`, `/openid/v1/jwks`, kube-public's `cluster-info` ConfigMap and the health endpoints' sub-paths (`/livez/ping`, …) answer 401 |
| An audit log | `audit-policy-file`, `audit-log-path`, the policy and the log directory as `extraVolumes` | creating a Secret is an audit event at `Metadata` level; its value appears nowhere in the log |
| Secrets encrypted in etcd | `encryption-provider-config` with a `secretbox` key and no `identity` provider | etcd holds the Secret as `k8s:enc:secretbox:v1:key1:…`, not its value |
| Pod Security admission | `admission-control-config-file`: `restricted` as the default for `enforce`, `audit` and `warn`, `kube-system` exempt | a pod without a `securityContext` in a namespace without a label is refused |
| Kubelet certificates verified | `kubelet-certificate-authority: /etc/kubernetes/pki/ca.crt` | `kubectl logs` works through kubelets serving certificates of the cluster CA |

`--anonymous-auth=false` is not enough on its own: the kubelet's probes of the API server (kubeadm's
`/livez` startup and liveness probes, its `/readyz` readiness probe) carry no credentials, so the API server
never turns ready and is restarted. The anonymous authenticator's conditions, matched by exact path, admit
those three paths and nothing else; a load balancer's health check uses the same paths.

## Joining nodes

A node joins with kubeadm's file discovery, `JoinConfiguration.discovery.file.kubeConfigPath` naming a
kubeconfig among the KubeadmConfig's files: the API server's endpoint, the cluster CA and the bootstrap
token as its user. Token discovery (`discovery.bootstrapToken` with `caCertHashes`) reads kube-public's
`cluster-info` ConfigMap without credentials, which this API server refuses. With the file, kubeadm trusts
the file's CA, reads `cluster-info` with the token (RBAC grants it to anonymous requests only, so the
answer is 403 and kubeadm keeps the file's CA) and bootstraps the kubelet with the same token. The e2e
writes the file with mode 0600 and checks that its CA has the hash `kubeadm token create
--print-join-command` prints.

The audit policy records who did what to which object: Secrets, ConfigMaps and token reviews at `Metadata`
level (never a body), other writes at `Request` level, reads at `Metadata`, health checks not at all.

The encryption key is generated per cluster and written only to the control plane. A cluster template
generates it per cluster as well and keeps it out of the user-data of any node but the control plane's; a
KMS provider instead of `secretbox` keeps the key off the node.

A namespace that needs less than `restricted` says so with a label: the e2e sets
`pod-security.kubernetes.io/enforce=baseline` on `default`, where two of its workload pods use what
`restricted` forbids on purpose (a user named in the image's `/etc/passwd`, which `runAsNonRoot` cannot
verify, and no seccomp profile, to prove the kubelet's `seccompDefault`).

## Kubelet

| Setting | kubeadm `KubeletConfiguration` | Checked by the e2e |
|---|---|---|
| Serving certificates of the cluster CA | `serverTLSBootstrap: true` | the node's `kubernetes.io/kubelet-serving` CSR names its name and address; once approved, the kubelet serves a certificate `curl --cacert /etc/kubernetes/pki/ca.crt` accepts |
| RuntimeDefault seccomp for every container | `seccompDefault: true`, shipped by the guest image's Kubernetes sysext (`kubelet.conf.d`) | `e2e/exec_routes_test.go` |

kube-controller-manager signs kubelet serving certificates but does not approve their requests. The e2e
approves each pending request of a node after checking that its requester is `system:node:<name>` and that
its subject alternative names are the node's name and address. A node can have two: kubeadm restarts the
kubelet in its `kubelet-finalize` phase, and the request of the first kubelet process stays pending next to
the one the restarted kubelet waits for. A cluster template runs an approver that checks every request the
same way, before nodes serve `kubectl logs`, `exec` and metrics.

## Network

The e2e applies a `CiliumClusterwideNetworkPolicy` that denies all traffic to and from every endpoint
outside `kube-system`; a pod's traffic to CoreDNS is refused under it, the node's is not. A cluster template
applies the same default and allows what each namespace needs with policies of its own. A policy that
denies `169.254.169.254/32` to pods backs up the guest image's own filter for that address
([images/README.md](../images/README.md), `vm-imds-filter.service`).
