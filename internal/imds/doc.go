// Package imds implements the Giant Swarm instance metadata service: the HTTP
// side of the contract systemd-imdsd in the guest is configured for by the
// hwdb record the image ships (HwdbFile, generated from Keys by HwdbRecord).
//
// # Contract
//
// The guest resolves a key as plain HTTP GET DataURL + key; every body is
// text/plain without a trailing newline unless the value carries one. 404 is
// what systemd-imdsd maps to KeyNotFound, 405 a wrong method; /user-data has
// its own codes (below) because its client is Ignition, not systemd-imdsd.
// No token flow is configured, so
// there is no IMDS_TOKEN_URL and no header the guest has to send. The
// caller is identified by its connection, within the one network the
// in-stack listener serves: the network names the VM whose switch port the
// connection came through (internal/network, port security binds a port to
// its lease), the server puts it into the request context, and every
// network gets its own Handler with a Resolver that knows that network's
// VMs only, because networks are separate L2 segments that may share a
// CIDR. A request the Resolver does not map to a VM is answered 403 for
// every key, and X-Forwarded-For is never consulted.
//
//	Key                            Method  Guest side
//	/hostname                      GET     systemd-imds --import -> firstboot.hostname
//	/region, /zone                 GET     systemd-imds -K region|zone (host name, network name)
//	/public-keys/                  GET     index, one line per key: 0, 1, ...
//	/public-keys/<n>               GET     <n>=0 is IMDS_KEY_SSH_KEY -> ssh.authorized_keys.root
//	/user-data                     GET     CAPI bootstrap data (Ignition JSON), gated, see below
//	/instance-id                   GET     vm-manager's VM ID
//	/kubernetes-version            GET     version to pass to systemd-sysupdate, see below
//	/cni-version                   GET     CNI sysext version, the same way
//	/layer-certificates            GET     installation layer certificates, see below
//	/metadata/<k>                  GET     free-form per-VM values
//	/attest/challenge              POST    ChallengeRequest JSON -> Challenge JSON
//	/attest/quote                  POST    QuoteRequest JSON -> QuoteResult JSON
//	/report                        POST    systemd-report upload --url= sink
//	/sysupdate/<component>/<file>  GET     SHA256SUMS, SHA256SUMS.gpg and artifacts
//
// # Attestation gating
//
// /user-data is served only once Instance.UserDataReleased is true. The
// Attestor decides whether a quote verifies; ReleasesUserData is the one rule
// that turns a verified quote into a release: only the initrd stage unlocks
// user-data, the ready stage is recorded for get_vm_attestation. Until then
// /user-data answers 503 with Retry-After and a one-line reason, which
// Ignition (the only client of this key; it is not an hwdb key) retries with
// backoff until its fetch timeout; a VM without user-data gets 204, which
// Ignition takes as "no config" and finishes its stages with nothing to do.
// 404 and 403 would both fail Ignition's fetch stage, see userData.
//
// User-data is served to the boot that applies it and then never again:
// once that boot is past Ignition (its verified ready-stage quote or its
// READY=1, whichever comes first), the VM service drops the user-data and
// /user-data answers 410 Gone for the rest of the VM's life. Later boots
// do not run Ignition, so nothing in the guest asks for it again, and
// whatever runs on the node afterwards, pods included, finds nothing.
//
// # Version selection for sysupdate
//
// The sysupdate directories are served unfiltered: their SHA256SUMS is signed
// at image build time and cannot be rewritten per VM, so a directory lists
// every version the host has. The guest selects its version explicitly by
// reading the plain keys /kubernetes-version and /cni-version and running
//
//	systemd-sysupdate --component=kubernetes update <version>
//	systemd-sysupdate --component=cni update <cni>-<release>
//
// The file names must match the MatchPattern of the transfers in the image
// (giantswarm-vm-base_@v_@u.root.raw etc. under /sysupdate/base/,
// kubernetes_@v.raw under /sysupdate/kubernetes/, cni_@v.raw under
// /sysupdate/cni/); the ArtifactSource is only
// asked for what the guest requests, directory listings are never produced.
//
// # Layer certificates
//
// /layer-certificates is the installation's layer certificates of create_vm,
// concatenated PEM CERTIFICATE blocks (each ending in a newline) in the
// caller's order; 404 when the VM has none. The initrd enrolls each into the
// .dm-verity keyring and, in the same order and before sealing the keyring,
// extends PCR 15 with
//
//	systemd-pcrextend --pcr=15 layer-certificate:<lowercase hex sha256 of the DER>
//
// The ready-stage quote covers PCR 15 and carries systemd's userspace
// measurement log; the verifier replays it and requires exactly the served
// certificates in order (internal/attest). Every PCR 15 record must be a
// systemd string record whose sha256 digest is that of its word, and the
// word a machine-id:, file-system: or layer-certificate: measurement: the
// guest extends PCR 15 with nothing else.
//
// # Keeping the image in sync
//
// Keys is the single source of truth. Changing a key that carries an hwdb
// property means regenerating HwdbFile from HwdbRecord; TestHwdbRecordParity
// fails until the file in images/ matches.
package imds
