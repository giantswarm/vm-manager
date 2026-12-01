#!/usr/bin/env bash
# Render assertions for helm/vm-manager: rules the templates encode that
# `helm lint` and the values schema cannot check. Runs in the chart workflow
# and as `make helm-verify`. Needs helm.
set -euo pipefail
cd "$(dirname "$0")/.."
CHART=helm/vm-manager

fail() { echo "verify-chart: FAIL: $*" >&2; exit 1; }

# A Dex install that sets only the platform identity contract: every render
# below has one, since the chart has no anonymous mode.
DEX=(--set global.domain=example.test
     --set global.identity.issuerUrl=https://dex.example.test
     --set global.identity.clientId=platform-client
     --set global.identity.existingSecret=idp
     --set global.identity.ca.secretName=dex-ca)

render() { helm template vmm "$CHART" "${DEX[@]}" "$@"; }
deployment() { render --show-only templates/deployment.yaml "$@"; }
args() { deployment "$@" | { grep -o -- '--[a-z-]*=[^ ]*' || true; }; }

# No identity provider, no install; no value turns authentication off or
# loosens it: a configuration that names one of the removed switches is
# refused by the schema instead of installing something else than it asked
# for.
if helm template vmm "$CHART" >/dev/null 2>&1; then
  fail "the chart renders without an identity provider"
fi
msg=$(helm template vmm "$CHART" 2>&1 || true)
grep -q 'oauth\..* is required' <<<"$msg" || fail "a render without an identity provider does not say what is missing: $msg"
for removed in oauth.enabled=false oauth.enabled=true oauth.allowPublicClientRegistration=true \
  oauth.dex.allowPrivateURLs=true oauth.sso.allowPrivateIPs=true; do
  if render --set "$removed" >/dev/null 2>&1; then
    fail "the schema accepts the removed value $removed"
  fi
done

# The pod shape: unprivileged, the devices from the device plugin, nothing
# mounted from the node, its own seccomp filter, the process launcher, the
# state and image directories.
got=$(args)
for flag in '--launcher=process' '--state-dir=/var/lib/vm-manager' '--image-dir=/var/lib/vm-manager/images' '--listen=:8080'; do
  echo "$got" | grep -qx -- "$flag" || fail "default render lacks $flag, got: $got"
done
server_sc() { deployment "$@" | sed -n '/^ *- name: vm-manager$/,$p' | sed -n '/^ *securityContext:$/,/^ *image:/p'; }
server_sc | grep -q '^ *privileged: false$' || fail "the server container must not be privileged"
server_sc | grep -q '^ *allowPrivilegeEscalation: false$' || fail "the server container must not escalate privileges"
server_sc | grep -q '^ *type: Unconfined$' || fail "the server container runs Unconfined under its own filter"
[ "$(server_sc | sed -n '/^ *add:$/,/^ *drop:$/p' | grep -c '^ *- [A-Z_]*$')" = 7 ] || fail "the server container adds exactly its seven capabilities"
server_sc | sed -n '/^ *drop:$/,+1p' | grep -q '^ *- ALL$' || fail "the server container drops every other capability"
server_sc | grep -q '^ *readOnlyRootFilesystem: true$' || fail "the server container writes its root filesystem"
# The security context is the chart's, not a value: none adds a capability,
# a profile or privileges.
for key in securityContext podSecurityContext; do
  if render --set "$key.privileged=true" >/dev/null 2>&1; then
    fail "the chart still takes $key: the pod's security context is fixed"
  fi
done
deployment | grep -q '^ *giantswarm.io/kvm: "1"$' || fail "the Deployment requests no device from the device plugin"
if deployment | grep -q 'hostPath'; then
  fail "the Deployment mounts a hostPath: component inputs are artifacts and volumes, never node paths"
fi
# The device plugin: the only node path of the chart, the kubelet's device
# plugin directory (the devices' health comes from sysfs), as root without
# capabilities; its pods carry a name of their own, outside the server's
# selector.
plugin() { render --show-only templates/daemonset-device-plugin.yaml "$@"; }
[ "$(plugin | grep -c '^ *path: ')" = 1 ] || fail "the device plugin mounts more than the kubelet's directory"
plugin | grep -qx ' *path: /var/lib/kubelet/device-plugins' || fail "the device plugin does not mount the kubelet's directory"
plugin | grep -qx ' *- device-plugin' || fail "the DaemonSet does not run vm-manager device-plugin"
plugin | grep -q -- '--host-root\|--device' && fail "the device plugin takes a host root or device list: it hands /dev/kvm and /dev/vhost-vsock alone"
plugin | grep -q 'privileged: true' && fail "the device plugin must not be privileged"
plugin | sed -n '/^ *drop:$/,+1p' | grep -q '^ *- ALL$' || fail "the device plugin keeps capabilities"
plugin | grep -qx ' *app.kubernetes.io/name: vm-manager-device-plugin' || fail "the device plugin's pods must not carry the server's selector labels"
# No way to run without the plugin: the chart refuses an off switch.
if render --set devicePlugin.enabled=false >/dev/null 2>&1; then
  fail "the chart still takes devicePlugin.enabled: the device plugin is not optional"
fi
# A rollout keeps the resource healthy: the new plugin surges in, on a socket
# named after its pod.
plugin | grep -q '^ *maxSurge: 1$' || fail "the device plugin's rollout does not surge"
plugin | grep -q '^ *maxUnavailable: 0$' || fail "the device plugin's rollout stops the old plugin before the new one serves"
plugin | grep -A3 'name: VM_MANAGER_DEVICE_PLUGIN_INSTANCE' | grep -q 'fieldPath: metadata.name' || fail "the device plugin's socket is not named after its pod"
# vm-manager filters itself always: no flag, and no value that turns it off.
if args | grep -q -- '--seccomp-filter'; then
  fail "the server still takes a seccomp switch: its filter is unconditional"
fi
if render --set seccompFilter=false >/dev/null 2>&1; then
  fail "the chart still takes seccompFilter: there is no way to run without the filter"
fi
# The init container needs no vsock: the runtime's own seccomp profile.
init_sc() { deployment "$@" | sed -n '/^ *- name: guest-image$/,/^ *containers:$/p' | sed -n '/^ *securityContext:$/,/^ *resources:/p'; }
init_sc | grep -q '^ *type: RuntimeDefault$' || fail "the guest-image init container runs without the runtime's seccomp profile"
deployment | grep -q '^ *type: Recreate$' || fail "the Deployment must roll with Recreate"
deployment | grep -q 'automountServiceAccountToken: false' || fail "the ServiceAccount token must not be mounted"

# The guest image: an init container pulls the artifact of the appVersion by
# default, a tag or a digest when set, always over HTTPS (a private CA from a
# ConfigMap for a lab registry or a mirror); off, no init container.
# The init container's block of the rendered pod spec (from its name to its
# volume mounts), so assertions cannot match the server container.
initc() { deployment "$@" | sed -n '/^ *- name: guest-image$/,/^ *volumeMounts:$/p'; }
initc | grep -qx ' *- pull' || fail "no guest-image init container running image pull"
appversion=$(grep '^appVersion:' "$CHART/Chart.yaml" | cut -d: -f2 | tr -d ' "')
initc | grep -qx " *- gsoci.azurecr.io/giantswarm/vm-manager-guest-image:$appversion" || fail "guest image reference is not the appVersion's ($appversion)"
initc --set guestImage.tag=1.2.3 | grep -qx ' *- gsoci.azurecr.io/giantswarm/vm-manager-guest-image:1.2.3' || fail "guestImage.tag is not used"
initc --set guestImage.digest=sha256:0123 | grep -qx ' *- gsoci.azurecr.io/giantswarm/vm-manager-guest-image@sha256:0123' || fail "guestImage.digest is not used"
# No plain HTTP: no flag renders, and the chart refuses the old value.
if deployment | grep -q -- '--plain-http'; then
  fail "the init container still reaches its registry over plain HTTP"
fi
if render --set guestImage.plainHTTP=true >/dev/null 2>&1; then
  fail "the chart still takes guestImage.plainHTTP: there is no plain HTTP"
fi
# A registry under a private CA: the CA from a ConfigMap, mounted and passed.
initc | grep -q -- '--registry-ca' && fail "a registry CA renders without guestImage.registryCA"
initc --set guestImage.registryCA.configMap=lab-ca | grep -qx ' *- --registry-ca=/etc/vm-manager/registry-ca/ca.crt' || fail "guestImage.registryCA renders no --registry-ca"
deployment --set guestImage.registryCA.configMap=lab-ca --set guestImage.registryCA.key=ca.pem | grep -A6 'name: registry-ca$' | grep -q 'key: ca.pem' || fail "guestImage.registryCA does not mount the ConfigMap's key"
initc | grep -qx ' *- --image-dir=/var/lib/vm-manager/images' || fail "the init container pulls into another directory than the server reads"
# The pull always verifies the artifact's signature: no flag renders, and the
# chart refuses the old opt-out.
if deployment | grep -q -- '--allow-unsigned'; then
  fail "the init container accepts unsigned guest images"
fi
if render --set guestImage.allowUnsigned=true >/dev/null 2>&1; then
  fail "the chart still takes guestImage.allowUnsigned: no value accepts an unsigned guest image"
fi
# Every quote is verified against the image's golden values: no flag turns
# attestation off or records golden values, and the chart refuses the old
# values.
if deployment | grep -q -- '--attestation'; then
  fail "the server still takes an attestation mode"
fi
for value in vm.attestation=noop vm.learnGolden=true; do
  if render --set "$value" >/dev/null 2>&1; then
    fail "the chart still takes ${value%%=*}: every quote is verified against the image's golden values"
  fi
done
# A released chart pulls the digest its release signed (guest-image.digest,
# written by the release pipeline before it packages the chart); a set tag or
# digest wins over it.
released=$(mktemp -d)
cp -r "$CHART" "$released/"
release_digest="sha256:$(printf '%064d' 7)"
echo "$release_digest" > "$released/$(basename "$CHART")/guest-image.digest"
released_initc() { helm template vmm "$released/$(basename "$CHART")" "${DEX[@]}" --show-only templates/deployment.yaml "$@" | sed -n '/^ *- name: guest-image$/,/^ *volumeMounts:$/p'; }
released_initc | grep -qx " *- gsoci.azurecr.io/giantswarm/vm-manager-guest-image@$release_digest" || fail "a released chart does not pull its release's digest"
released_initc --set guestImage.tag=1.2.3 | grep -qx ' *- gsoci.azurecr.io/giantswarm/vm-manager-guest-image:1.2.3' || fail "a set tag does not win over the release's digest"
released_initc --set guestImage.digest=sha256:0123 | grep -qx ' *- gsoci.azurecr.io/giantswarm/vm-manager-guest-image@sha256:0123' || fail "a set digest does not win over the release's digest"
rm -rf "$released"
if initc | grep -q 'privileged: true'; then
  fail "the init container must not be privileged"
fi
[ "$(deployment | grep -c 'name: VM_MANAGER_STATE_DIR$')" = 2 ] || fail "both containers must carry VM_MANAGER_STATE_DIR (the CLI's defaults inside the pod)"
if deployment --set guestImage.enabled=false | grep -q 'initContainers'; then
  fail "guestImage.enabled=false still renders an init container"
fi
deployment --set guestImage.pullSecret=mirror-creds | grep -q 'secretName: mirror-creds' || fail "guestImage.pullSecret is not mounted"
deployment --set guestImage.pullSecret=mirror-creds | grep -q 'name: DOCKER_CONFIG' || fail "guestImage.pullSecret sets no DOCKER_CONFIG"

# The state directory: emptyDir by default, the named claim, the chart's own
# claim with persistence.create; the init container writes the same volume.
deployment | grep -A1 'name: state$' | grep -q 'emptyDir' || fail "default state volume is not an emptyDir"
[ "$(deployment | grep -c 'mountPath: /var/lib/vm-manager$')" = 2 ] || fail "the state volume must be mounted in the init container and the server"
deployment --set persistence.existingClaim=vm-state | grep -q 'claimName: vm-state' || fail "persistence.existingClaim is not mounted"
render --set persistence.create=true --show-only templates/state-pvc.yaml | grep -q 'name: vmm-vm-manager-state' || fail "persistence.create renders no claim"
deployment --set persistence.create=true | grep -q 'claimName: vmm-vm-manager-state' || fail "persistence.create is not mounted"

# OAuth from the identity contract: issuer, client, CA file and trusted
# audiences = union(oauth.trustedAudiences | default [global.identity.clientId],
# muster.mcpServer.auth.requiredAudiences), de-duplicated, order stable.
got=$(args "${DEX[@]}")
echo "$got" | grep -qx -- '--dex-issuer-url=https://dex.example.test' || fail "issuer from global.identity: got '$got'"
echo "$got" | grep -qx -- '--dex-client-id=platform-client' || fail "client id from global.identity: got '$got'"
echo "$got" | grep -qx -- '--dex-ca-file=/etc/vm-manager/idp-ca/ca.crt' || fail "CA file from global.identity.ca: got '$got'"
echo "$got" | grep -qx -- '--oauth-trusted-audiences=platform-client' || fail "trusted audiences from global.identity alone: got '$got'"
echo "$got" | grep -qx -- '--oauth-base-url=https://vmm-vm-manager.example.test' || fail "base URL from global.domain: got '$got'"
got=$(args "${DEX[@]}" --set-json 'muster.mcpServer.auth.requiredAudiences=["kubernetes"]' | grep -- '--oauth-trusted-audiences=' | cut -d= -f2-)
[ "$got" = "platform-client,kubernetes" ] || fail "global.identity + requiredAudiences: want platform-client,kubernetes, got '$got'"
got=$(args "${DEX[@]}" --set-json 'oauth.trustedAudiences=["portal","kubernetes"]' \
  --set-json 'muster.mcpServer.auth.requiredAudiences=["kubernetes","dex-k8s-authenticator"]' | grep -- '--oauth-trusted-audiences=' | cut -d= -f2-)
[ "$got" = "portal,kubernetes,dex-k8s-authenticator" ] || fail "explicit list + requiredAudiences, de-duplicated: got '$got'"
deployment "${DEX[@]}" | grep -q 'secretName: dex-ca' || fail "the CA Secret is not mounted"
deployment "${DEX[@]}" | grep -A3 'name: DEX_CLIENT_SECRET' | grep -q 'name: idp$' || fail "the client secret does not come from global.identity.existingSecret"
if render "${DEX[@]}" --show-only templates/oauth-secret.yaml 2>/dev/null | grep -q 'kind: Secret'; then
  fail "an existing identity Secret still renders the chart's own"
fi

# No switch that turns authentication off or loosens it is ever rendered.
got=$(args --set-json 'oauth.sso.allowPrivateIPJWKSHosts=["keys.example.test"]' --set muster.mcpServer.enabled=true)
if echo "$got" | grep -q -- '--enable-oauth\|--allow-public-client-registration\|--allow-private-oauth-urls\|--sso-allow-private-ips='; then
  fail "a removed authentication switch is rendered: '$got'"
fi

# The MCPServer: the tool-group label the platform tiers by, the in-cluster
# URL, the auth block with the audiences muster requests at login, the display
# name the Dev Portal shows (none when muster.mcpServer.displayName is empty).
mcp=$(render "${DEX[@]}" --set muster.mcpServer.enabled=true --set-json 'muster.mcpServer.auth.requiredAudiences=["kubernetes"]' --show-only templates/mcpserver.yaml)
echo "$mcp" | grep -q '^ *agent-platform.giantswarm.io/tool-group: agent-platform$' || fail "the MCPServer lacks the agent-platform tool-group label"
echo "$mcp" | grep -q '^ *muster.giantswarm.io/type: vm-manager$' || fail "the MCPServer lacks the muster type label"
echo "$mcp" | grep -q 'url: http://vmm-vm-manager.default.svc.cluster.local:8080/mcp' || fail "the MCPServer URL is not the in-cluster Service"
echo "$mcp" | grep -q 'forwardToken: true' || fail "the MCPServer does not forward the token"
echo "$mcp" | grep -q -- '^ *- kubernetes$' || fail "the MCPServer does not list requiredAudiences"
echo "$mcp" | grep -qxF '    ui.giantswarm.io/display-name: "VM Manager"' || fail "the MCPServer lacks the display name the Dev Portal shows"
got=$(render --set muster.mcpServer.enabled=true --set-string 'muster.mcpServer.displayName=VMs: all of them' --show-only templates/mcpserver.yaml)
echo "$got" | grep -qxF '    ui.giantswarm.io/display-name: "VMs: all of them"' || fail "muster.mcpServer.displayName does not set the display name"
got=$(render --set muster.mcpServer.enabled=true --set muster.mcpServer.displayName= --show-only templates/mcpserver.yaml)
if echo "$got" | grep -qF 'ui.giantswarm.io/display-name'; then
  fail "an empty muster.mcpServer.displayName renders the display name"
fi
render --set muster.mcpServer.enabled=true --show-only templates/mcpserver.yaml | grep -q '^ *type: oauth$' || fail "the MCPServer lacks its auth block"
if render --show-only templates/mcpserver.yaml 2>/dev/null | grep -q 'kind: MCPServer'; then
  fail "the MCPServer renders while muster.mcpServer.enabled is false"
fi

# The NetworkPolicy, always rendered, is also the guests' (their traffic is
# NAT out of the pod): no value turns it off or opens every destination. The
# guests reach public addresses only: the private ranges holding the
# cluster's networks, link-local and Azure's WireServer are always excepted.
policy() { render "$@" --show-only templates/networkpolicy.yaml; }
np=$(policy)
grep -q '^kind: NetworkPolicy$' <<<"$np" || fail "the default render has no NetworkPolicy"
grep -q '^ *- {}$' <<<"$np" && fail "the policy admits every destination"
for want in 'cidr: 0.0.0.0/0' '- 10.0.0.0/8' '- 172.16.0.0/12' '- 192.168.0.0/16' '- 100.64.0.0/10' '- 169.254.0.0/16' '- 168.63.129.16/32'; do
  grep -qF -- "$want" <<<"$np" || fail "the guests' rule lacks '$want'"
done
[ "$(grep -c 'cidr: 0.0.0.0/0' <<<"$np")" = 1 ] || fail "a second 0.0.0.0/0 block bypasses the guests' exceptions"
grep -q '^ *app.kubernetes.io/name: muster$' <<<"$np" || fail "the default ingress does not admit muster"
grep -q '^ *port: 8080$' <<<"$np" || fail "the ingress rule does not name the API port"
for removed in 'networkPolicy.enabled=false' 'networkPolicy.guestEgress=true'; do
  if render --set "$removed" >/dev/null 2>&1; then
    fail "the schema accepts the removed $removed"
  fi
done
grep -q '^  ingress: \[\]$' <<<"$(policy --set-json 'networkPolicy.ingressPods=[]')" || fail "no named caller still admits ingress"
grep -qF -- '- 203.0.113.0/24' <<<"$(policy --set-json 'networkPolicy.excludedCIDRs=["203.0.113.0/24"]')" || fail "excludedCIDRs is not excepted from the guests' rule"
grep -qF 'cidr: 10.20.30.40/32' <<<"$(policy --set-json 'networkPolicy.privateCIDRs=["10.20.30.40/32"]')" || fail "privateCIDRs renders no block"
for bad in 169.254.169.254/32 169.0.0.0/8 168.63.0.0/16 8.8.8.0/24 0.0.0.0/1 10.0.0.0/7; do
  if policy --set-json "networkPolicy.privateCIDRs=[\"$bad\"]" >/dev/null 2>&1; then
    fail "privateCIDRs accepts $bad: it overlaps link-local or WireServer, or is not inside one private range"
  fi
done
for good in 10.20.30.40/32 172.18.0.0/16 192.168.1.0/24 100.64.0.1/32; do
  policy --set-json "networkPolicy.privateCIDRs=[\"$good\"]" >/dev/null || fail "privateCIDRs refuses the private $good"
done
peer=$(policy --set-json 'networkPolicy.egressPeers=[{"namespace":"dex","matchLabels":{"app":"dex"},"ports":[5556]}]')
grep -q 'kubernetes.io/metadata.name: dex' <<<"$peer" && grep -q '^ *app: dex$' <<<"$peer" && grep -q 'port: 5556' <<<"$peer" \
  || fail "egressPeers renders no namespace, pod and port"
if policy --set-json 'networkPolicy.egressPeers=[{"namespace":"dex"}]' >/dev/null 2>&1; then
  fail "an egressPeers entry without ports renders"
fi

# The ServiceMonitor: off by default, needs both metrics.enabled and
# serviceMonitor.enabled, scrapes the Service's own port and path, and
# carries the tenant label the platform sets through serviceMonitor.labels.
if render --show-only templates/servicemonitor.yaml 2>/dev/null | grep -q 'kind: ServiceMonitor'; then
  fail "the ServiceMonitor renders by default"
fi
if render --set serviceMonitor.enabled=true --set metrics.enabled=false --show-only templates/servicemonitor.yaml 2>/dev/null | grep -q 'kind: ServiceMonitor'; then
  fail "serviceMonitor.enabled still renders the ServiceMonitor with metrics.enabled=false"
fi
sm=$(render --set serviceMonitor.enabled=true --set-json 'serviceMonitor.labels={"observability.giantswarm.io/tenant":"giantswarm"}' --show-only templates/servicemonitor.yaml)
echo "$sm" | grep -q '^ *observability.giantswarm.io/tenant: giantswarm$' || fail "serviceMonitor.labels is not rendered on the ServiceMonitor"
echo "$sm" | grep -q '^ *- port: http$' || fail "the ServiceMonitor does not scrape the http port"
echo "$sm" | grep -q '^ *path: /metrics$' || fail "the ServiceMonitor does not scrape /metrics"
# Its scrapers reach the API port while it is rendered, and only then: the
# observability platform's alloy-metrics by default, no namespace wholesale.
scrape=$(policy --set serviceMonitor.enabled=true)
grep -A8 'kubernetes.io/metadata.name: kube-system$' <<<"$scrape" | grep -q '^ *app.kubernetes.io/instance: alloy-metrics$' \
  || fail "the rendered ServiceMonitor's default scraper, alloy-metrics in kube-system, is not admitted"
grep -q 'alloy-metrics' <<<"$np" && fail "a scraper is admitted while no ServiceMonitor is rendered"
grep -q 'alloy-metrics' <<<"$(policy --set serviceMonitor.enabled=true --set metrics.enabled=false)" \
  && fail "a scraper is admitted while metrics are off"
own=$(policy --set serviceMonitor.enabled=true --set-json 'serviceMonitor.scrapers=[{"namespace":"monitoring","matchLabels":{"app.kubernetes.io/name":"prometheus"}}]')
grep -A8 'kubernetes.io/metadata.name: monitoring$' <<<"$own" | grep -q '^ *app.kubernetes.io/name: prometheus$' || fail "serviceMonitor.scrapers renders no namespace and pod"
if policy --set serviceMonitor.enabled=true --set-json 'serviceMonitor.scrapers=[{"namespace":"monitoring"}]' >/dev/null 2>&1; then
  fail "a scraper without matchLabels, a whole namespace, renders"
fi
# The exposition answers nothing without a token: the scrape presents the
# chart's scrape token, which vm-manager reads from the same Secret.
echo "$sm" | grep -q '^ *type: Bearer$' || fail "the ServiceMonitor scrapes without a token"
echo "$sm" | grep -A2 '^ *credentials:$' | grep -q 'name: vmm-vm-manager-metrics$' || fail "the ServiceMonitor does not present the scrape token's Secret"
args | grep -qx -- '--metrics-token-file=/etc/vm-manager/metrics/token' || fail "vm-manager does not read the scrape token"
deployment | grep -A2 'name: metrics-token$' | grep -q 'secretName: vmm-vm-manager-metrics$' || fail "the scrape token's Secret is not mounted"
token=$(render --show-only templates/metrics-secret.yaml | sed -n 's/^ *token: "\(.*\)"$/\1/p' | base64 -d)
[[ $token =~ ^[A-Za-z0-9]{64}$ ]] || fail "the generated scrape token is not 64 alphanumerics: '$token'"
if render --set metrics.enabled=false | grep -q 'metrics-token'; then
  fail "metrics.enabled=false still renders the scrape token"
fi

# The helm.sh/chart label is a valid label value (at most 63 characters,
# alphanumeric at both ends) for any chart version: the cut of a long dev
# version can land on ".", on "_" (from "+") or on a run like "--.". The
# version is set by packaging, since `helm template --version` does not apply
# to a chart directory.
pkg=$(mktemp -d)
trap 'rm -rf "$pkg"' EXIT
label_re='^(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?$'
for v in 0.1.0 \
  0.22.1-dev.renovate-ubuntu-26-x.2026-09-22.14-54-24.h1a2b3c4 \
  0.22.1-dev.renovate-ubuntu-26-x.2026-09-22.14-54-24+h1a2b3c4 \
  0.22.1-dev.renovate-ubuntu-26-x.2026-09-22.14-54---.h1a2b3c4; do
  helm package "$CHART" --version "$v" -d "$pkg" >/dev/null
  labels=$(helm template vmm "$pkg/vm-manager-$v.tgz" "${DEX[@]}" | sed -n 's/^ *helm\.sh\/chart: *//p' | sort -u)
  [ -n "$labels" ] || fail "version $v renders no helm.sh/chart label"
  while IFS= read -r l; do
    [[ ${#l} -le 63 && $l =~ $label_re ]] || fail "version $v renders helm.sh/chart '$l', not a valid label value"
  done <<<"$labels"
done

# OTLP export is opt-in: no OTEL_ variable without observability.otel.endpoint,
# and with it the exporter, the parent-based sampler and the pod's k8s
# resource attributes; the policy opens the collector's namespace and port.
if render | grep -q 'OTEL_'; then
  fail "the default render sets an OTEL_ variable"
fi
otel=$(deployment --set observability.otel.endpoint=http://otlp-gateway.kube-system.svc:4317 --set observability.otel.headers=X-Scope-OrgID=giantswarm)
for want in \
  'OTEL_EXPORTER_OTLP_ENDPOINT' 'value: "http://otlp-gateway.kube-system.svc:4317"' \
  'OTEL_EXPORTER_OTLP_PROTOCOL' 'value: "grpc"' \
  'OTEL_EXPORTER_OTLP_HEADERS' 'value: "X-Scope-OrgID=giantswarm"' \
  'OTEL_TRACES_SAMPLER' 'value: "parentbased_traceidratio"' \
  'OTEL_TRACES_SAMPLER_ARG' 'value: "0.1"' \
  'value: "k8s.pod.name=$(POD_NAME),k8s.namespace.name=$(POD_NAMESPACE),k8s.node.name=$(NODE_NAME)"'; do
  grep -qF -- "$want" <<<"$otel" || fail "observability.otel.endpoint renders no '$want'"
done
otlp_policy=$(policy --set observability.otel.endpoint=http://otlp-gateway.kube-system.svc:4317 | grep -A9 'OTLP collector')
grep -q 'kubernetes.io/metadata.name: kube-system' <<<"$otlp_policy" && grep -q 'port: 4317' <<<"$otlp_policy" \
  || fail "observability.otel.endpoint opens no egress to the collector's namespace on 4317"
# An external collector is a public address, which the guests' rule admits:
# no rule of its own, and never a second 0.0.0.0/0.
otlp_policy=$(policy --set observability.otel.endpoint=https://otlp.example.com)
grep -q 'OTLP collector' <<<"$otlp_policy" && fail "an external collector gets a rule of its own"
[ "$(grep -c 'cidr: 0.0.0.0/0' <<<"$otlp_policy")" = 1 ] || fail "an external collector opens a second 0.0.0.0/0"

# The schema refuses a key the chart does not know.
render >/dev/null || fail "the identity contract alone does not render"
if render --set bogus=1 >/dev/null 2>&1; then
  fail "values.schema.json accepted an unknown key"
fi

echo "verify-chart: ok"
