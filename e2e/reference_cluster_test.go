//go:build e2e

package e2e

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The reference cluster's API server configuration (docs/reference-cluster.md):
// files Ignition writes on the control plane, which kubeadm mounts into the
// API server (kubeadmInitConfig's extraVolumes).
const (
	authenticationConfigPath = "/etc/kubernetes/authentication/config.yaml"
	auditPolicyPath          = "/etc/kubernetes/audit/policy.yaml"
	auditLogPath             = "/var/log/kubernetes/audit/audit.log"
	encryptionConfigPath     = "/etc/kubernetes/encryption/config.yaml"
	admissionConfigPath      = "/etc/kubernetes/admission/config.yaml"

	// authenticationConfig authenticates a request without credentials
	// only on the three health endpoints, matched by exact path: the
	// kubelet's probes of the API server (kubeadm's /livez startup and
	// liveness, /readyz readiness) carry none. Every other path answers 401
	// to it; --anonymous-auth=false would fail those probes too.
	authenticationConfig = `apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
anonymous:
  enabled: true
  conditions:
  - path: /livez
  - path: /readyz
  - path: /healthz
`

	// auditPolicy records who did what to which object, never a body of a
	// Secret, ConfigMap or token review, and the bodies of other writes.
	auditPolicy = `apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
- RequestReceived
rules:
- level: None
  nonResourceURLs:
  - /healthz*
  - /livez*
  - /readyz*
- level: Metadata
  resources:
  - group: ""
    resources: ["secrets", "configmaps"]
  - group: authentication.k8s.io
    resources: ["tokenreviews"]
- level: Request
  verbs: ["create", "update", "patch", "delete", "deletecollection"]
- level: Metadata
`

	// encryptionConfig encrypts Secrets with secretbox and has no identity
	// provider: nothing is read or written in plain text.
	encryptionConfig = `apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources:
  - secrets
  providers:
  - secretbox:
      keys:
      - name: key1
        secret: %s
`

	// admissionConfig enforces the restricted Pod Security Standard on
	// every namespace but kube-system, where the CNI, kube-proxy and the
	// control plane run privileged.
	admissionConfig = `apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: PodSecurity
  configuration:
    apiVersion: pod-security.admission.config.k8s.io/v1
    kind: PodSecurityConfiguration
    defaults:
      enforce: restricted
      enforce-version: latest
      audit: restricted
      audit-version: latest
      warn: restricted
      warn-version: latest
    exemptions:
      namespaces:
      - kube-system
`

	// The namespace of the restricted check, and the label that lowers
	// the default namespace to baseline: two of the workload pods use what
	// restricted forbids on purpose, a user named in the image's
	// /etc/passwd (runAsNonRoot cannot verify it) and no seccomp profile
	// (to prove the kubelet's seccompDefault).
	restrictedNamespace = "restricted-check"
	baselineLabel       = "pod-security.kubernetes.io/enforce=baseline"
	referenceSecret     = "reference-cluster-check"
	// csrWithin is how long a node's serving CSRs take to appear and its
	// kubelet to serve the signed certificate.
	csrWithin = 4 * time.Minute
)

// discoveryKubeconfigPath is the worker's kubeadm discovery file.
const discoveryKubeconfigPath = "/etc/kubernetes/discovery.conf"

// discoveryKubeconfig is the worker's discovery file: the API server's
// endpoint, the cluster CA and the bootstrap token as its user. Token
// discovery (discovery.bootstrapToken) reads the kube-public cluster-info
// ConfigMap without credentials, which the reference API server refuses
// (401). With the file kubeadm trusts its CA, reads cluster-info with the
// token (RBAC grants it to anonymous requests only, 403, which kubeadm takes
// as "keep the file's CA") and bootstraps the kubelet with the same token.
const discoveryKubeconfig = `apiVersion: v1
kind: Config
clusters:
- name: kubernetes
  cluster:
    server: https://%[1]s
    certificate-authority-data: %[2]s
contexts:
- name: tls-bootstrap
  context:
    cluster: kubernetes
    user: tls-bootstrap
current-context: tls-bootstrap
users:
- name: tls-bootstrap
  user:
    token: %[3]s
`

// caCertHash is kubeadm's CA certificate hash (--discovery-token-ca-cert-hash)
// of a PEM certificate: sha256 of its SubjectPublicKeyInfo.
func caCertHash(t *testing.T, caPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(caPEM))
	require.NotNil(t, block, "a PEM block in the cluster CA")
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// controlPlaneFiles are the API server's authentication, audit policy,
// encryption and admission configuration, written by Ignition before kubeadm init, with a
// fresh secretbox key.
func controlPlaneFiles(t *testing.T) []map[string]any {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	return []map[string]any{
		ignitionFile(authenticationConfigPath, 0o600, authenticationConfig),
		ignitionFile(auditPolicyPath, 0o600, auditPolicy),
		ignitionFile(encryptionConfigPath, 0o600, fmt.Sprintf(encryptionConfig, base64.StdEncoding.EncodeToString(key))),
		ignitionFile(admissionConfigPath, 0o600, admissionConfig),
	}
}

// csrList is the part of `kubectl get csr -o json` the approval reads.
type csrList struct {
	Items []struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			SignerName string `json:"signerName"`
			Username   string `json:"username"`
			Request    string `json:"request"`
		} `json:"spec"`
		Status struct {
			Conditions []struct {
				Type string `json:"type"`
			} `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}

// parseCSR decodes a CertificateSigningRequest's spec.request (base64 of a
// PEM CERTIFICATE REQUEST) and checks its signature.
func parseCSR(t *testing.T, request string) *x509.CertificateRequest {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(request)
	require.NoError(t, err)
	block, _ := pem.Decode(raw)
	require.NotNil(t, block, "a PEM block in the CSR")
	require.Equal(t, "CERTIFICATE REQUEST", block.Type)
	req, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, req.CheckSignature(), "the CSR is signed by its own key")
	return req
}

// approveServingCSR approves the kubelet serving certificates the node asked
// for (serverTLSBootstrap) until its kubelet serves one of the cluster CA:
// every pending kubernetes.io/kubelet-serving request by system:node:<node>
// whose subject alternative names are the node's name and address. kubeadm
// restarts the kubelet in its kubelet-finalize phase, so a node can leave the
// request of its first kubelet process pending next to the one its kubelet
// waits for; each is checked and approved on its own, as a cluster's CSR
// approver does. kube-controller-manager signs them with the cluster CA, which
// the API server checks kubelets against (--kubelet-certificate-authority).
func approveServingCSR(ctx context.Context, t *testing.T, cp, node *guest, name, ip string) {
	t.Helper()
	kubelet := "https://" + ip + ":10250/healthz"
	approved := 0
	deadline := time.Now().Add(csrWithin)
	for {
		approved += approvePendingServingCSRs(ctx, t, cp, name, ip)
		// The kubelet fetches its signed certificate and serves with it; its
		// healthz refuses a request without credentials.
		res, err := node.run(ctx, "curl -s --max-time 10 -o /dev/null -w '%{http_code}' --cacert /etc/kubernetes/pki/ca.crt "+kubelet)
		if err == nil && res.ExitCode == 0 && strings.TrimSpace(res.Stdout) == "401" && approved > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the kubelet of %s serves no certificate of the cluster CA within %s after %d approved serving CSRs:\n%s\n%s\n%s",
				name, csrWithin, approved,
				cp.sh(ctx, kubectlInGuest+" get csr"),
				node.sh(ctx, "curl -sv --max-time 10 -o /dev/null --cacert /etc/kubernetes/pki/ca.crt "+kubelet+" 2>&1 | tail -n 15 || true"),
				node.sh(ctx, "journalctl -u kubelet --no-pager | grep -i -E 'certificate|csr' | tail -n 20 || true"))
		}
		time.Sleep(clusterPollEvery)
	}
}

// approvePendingServingCSRs approves each pending kubelet serving request of
// the node after checking its requester, subject and names, and returns how
// many it approved.
func approvePendingServingCSRs(ctx context.Context, t *testing.T, cp *guest, name, ip string) int {
	t.Helper()
	var list csrList
	require.NoError(t, json.Unmarshal([]byte(cp.sh(ctx, kubectlInGuest+" get csr -o json")), &list))
	approved := 0
	for _, csr := range list.Items {
		if csr.Spec.SignerName != "kubernetes.io/kubelet-serving" || csr.Spec.Username != "system:node:"+name || len(csr.Status.Conditions) > 0 {
			continue
		}
		req := parseCSR(t, csr.Spec.Request)
		require.Equal(t, "system:node:"+name, req.Subject.CommonName, "CSR %s of %s names the node as its subject", csr.Metadata.Name, name)
		require.Equal(t, []string{name}, req.DNSNames, "CSR %s of %s names the node and no other host", csr.Metadata.Name, name)
		require.Len(t, req.IPAddresses, 1, "CSR %s of %s names one address", csr.Metadata.Name, name)
		require.Equal(t, ip, req.IPAddresses[0].String(), "CSR %s of %s names the node's address", csr.Metadata.Name, name)
		require.Empty(t, req.URIs, "CSR %s of %s names no URI", csr.Metadata.Name, name)
		require.Empty(t, req.EmailAddresses, "CSR %s of %s names no email address", csr.Metadata.Name, name)
		cp.sh(ctx, kubectlInGuest+" certificate approve "+csr.Metadata.Name)
		t.Logf("approved kubelet serving CSR %s of %s: DNS %v, IP %v", csr.Metadata.Name, name, req.DNSNames, req.IPAddresses)
		approved++
	}
	return approved
}

// lowerDefaultToBaseline labels the default namespace baseline before the
// workloads run there (see baselineLabel).
func lowerDefaultToBaseline(ctx context.Context, t *testing.T, cp *guest) {
	t.Helper()
	cp.sh(ctx, kubectlInGuest+" label namespace default "+baselineLabel)
}

// assertReferenceCluster checks the reference cluster's settings on the
// running cluster: anonymous requests refused but on the three health
// endpoints, Pod Security restricted
// enforced, a Secret encrypted in etcd and audited without its value, and
// kubelets serving certificates of the cluster CA, verified by the API server.
func assertReferenceCluster(ctx context.Context, t *testing.T, cp *guest, cpIP string) {
	t.Helper()
	anonymous := func(path string) string {
		return cp.sh(ctx, "curl -s --max-time 10 -o /dev/null -w '%{http_code}' --cacert /etc/kubernetes/pki/ca.crt 'https://"+cpIP+":6443"+path+"'")
	}
	for _, path := range []string{"/version", "/api", "/apis", "/metrics", "/livez/ping", "/readyz/etcd", "/healthz/log", "/openid/v1/jwks",
		"/api/v1/namespaces/kube-public/configmaps/cluster-info"} {
		assert.Equal(t, "401", anonymous(path), "an anonymous GET %s", path)
	}
	for _, path := range []string{"/livez", "/readyz", "/healthz"} {
		assert.Equal(t, "200", anonymous(path), "an anonymous GET %s, as the kubelet probes it", path)
	}

	cp.sh(ctx, kubectlInGuest+" create namespace "+restrictedNamespace)
	res, err := cp.run(ctx, kubectlInGuest+" -n "+restrictedNamespace+" run plain --image="+sandboxImage+" --restart=Never 2>&1")
	require.NoError(t, err)
	assert.NotEqual(t, 0, res.ExitCode, "a pod without a securityContext in a namespace without a label")
	assert.Contains(t, res.Stdout, `violates PodSecurity "restricted:latest"`, "Pod Security admission refuses it")
	t.Logf("restricted enforced: %s", strings.TrimSpace(res.Stdout))

	value := "reference-cluster-" + randomHex(8)
	cp.sh(ctx, kubectlInGuest+" -n default create secret generic "+referenceSecret+" --from-literal=value="+value)
	etcd := "crictl exec $(crictl ps -q --name etcd) etcdctl --endpoints https://127.0.0.1:2379 " +
		"--cacert /etc/kubernetes/pki/etcd/ca.crt --cert /etc/kubernetes/pki/etcd/server.crt --key /etc/kubernetes/pki/etcd/server.key " +
		"get /registry/secrets/default/" + referenceSecret + " --print-value-only"
	stored := cp.sh(ctx, etcd+" | tr -c '[:print:]' '.'")
	assert.True(t, strings.HasPrefix(stored, "k8s:enc:secretbox:v1:key1:"), "the Secret is stored encrypted: %.40q", stored)
	assert.NotContains(t, stored, value, "the Secret's value in etcd")

	audit := cp.sh(ctx, "grep -F '\"name\":\""+referenceSecret+"\"' "+auditLogPath+" | grep -F '\"verb\":\"create\"' | head -n1")
	assert.Contains(t, audit, `"level":"Metadata"`, "the creation is audited at Metadata level")
	assert.Contains(t, audit, `"resource":"secrets"`, "the audit event names the Secret")
	assert.NotContains(t, cp.sh(ctx, "cat "+auditLogPath), value, "the Secret's value in the audit log")

	logs, err := cp.run(ctx, kubectlInGuest+" -n kube-system logs --tail=1 $("+kubectlInGuest+" -n kube-system get pods -l k8s-app=kube-dns -o name | head -n1)")
	require.NoError(t, err)
	assert.Equal(t, 0, logs.ExitCode, "kubectl logs through a kubelet the API server verifies: %s", logs.Stderr)
	t.Logf("reference cluster: anonymous refused, restricted enforced, Secret %s stored as %.40q, audited, kubelet certificates verified", referenceSecret, stored)
}

// defaultDenyPolicy denies all traffic to and from every endpoint outside
// kube-system: an ingress and an egress section without a peer select no
// traffic, so Cilium drops everything a namespace does not allow with a
// policy of its own.
const (
	defaultDenyPath   = "/run/vm-manager-e2e/default-deny.yaml"
	defaultDenyPolicy = `apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: default-deny
spec:
  endpointSelector:
    matchExpressions:
    - key: k8s:io.kubernetes.pod.namespace
      operator: NotIn
      values:
      - kube-system
  ingress:
  - {}
  egress:
  - {}
`
	defaultDenyWithin = time.Minute
)

// assertDefaultDeny applies defaultDenyPolicy and checks it: from the
// giant-swarm pod's network namespace CoreDNS's ready endpoint answers
// before and not after, while the node still reaches it (kube-system is not
// selected).
func assertDefaultDeny(ctx context.Context, t *testing.T, cp, worker *guest) {
	t.Helper()
	dns := cp.sh(ctx, kubectlInGuest+" -n kube-system get pods -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}'")
	require.NotEmpty(t, dns, "a CoreDNS pod address")
	pid := worker.sh(ctx, "crictl inspect -o go-template --template '{{.info.pid}}' $(crictl ps -q --label io.kubernetes.pod.name="+podGiantSwarm+")")
	ready := fmt.Sprintf("curl -s -o /dev/null -w '%%{http_code}' --max-time 3 http://%s:%d/ready", dns, corednsReadyPort)
	fromPod := func() string {
		res, err := worker.run(ctx, "nsenter --net=/proc/"+pid+"/ns/net "+ready)
		require.NoError(t, err)
		return strings.TrimSpace(res.Stdout)
	}
	require.Equal(t, "200", fromPod(), "CoreDNS answers the pod before the policy")

	cp.put(ctx, defaultDenyPath, []byte(defaultDenyPolicy))
	cp.sh(ctx, kubectlInGuest+" apply -f "+defaultDenyPath)
	assert.Eventually(t, func() bool { return fromPod() == "000" }, defaultDenyWithin, clusterPollEvery,
		"Cilium drops the pod's traffic to CoreDNS under default-deny")
	assert.Equal(t, "200", worker.sh(ctx, ready), "the node, outside every namespace the policy selects, still reaches CoreDNS")
	t.Logf("default-deny: the %s pod no longer reaches CoreDNS %s; the node does", podGiantSwarm, dns)
}
