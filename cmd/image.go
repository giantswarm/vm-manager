package cmd

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/giantswarm/vm-manager/internal/attest"
	"github.com/giantswarm/vm-manager/internal/uefivars"
	"github.com/giantswarm/vm-manager/pkg/guestimage"
)

// imageDirOptions resolve the image directory the image subcommands work on:
// --image-dir, else <state-dir>/images like the server.
type imageDirOptions struct {
	stateDir string
	imageDir string
}

func (o *imageDirOptions) addFlags(f *pflag.FlagSet) {
	f.StringVar(&o.stateDir, "state-dir", envOr("VM_MANAGER_STATE_DIR", defaultStateDir()), "State directory of the server; only its images subdirectory is used unless --image-dir is set (VM_MANAGER_STATE_DIR)")
	f.StringVar(&o.imageDir, "image-dir", envOr("VM_MANAGER_IMAGE_DIR", ""), "Image directory; default: <state-dir>/images (VM_MANAGER_IMAGE_DIR)")
}

func (o *imageDirOptions) dir() string {
	if o.imageDir != "" {
		return o.imageDir
	}
	return filepath.Join(o.stateDir, imagesSubdir)
}

type imageArtifactOptions struct {
	imageDirOptions
	registryCAs []string
}

func (o *imageArtifactOptions) addFlags(f *pflag.FlagSet) {
	o.imageDirOptions.addFlags(f)
	addRegistryCAFlag(f, &o.registryCAs)
}

func (o *imageArtifactOptions) options() guestimage.Options {
	return guestimage.Options{RegistryCAs: o.registryCAs, Logger: slog.Default()}
}

// addRegistryCAFlag adds --registry-ca: the registry is always reached over
// HTTPS with its certificate verified, against the system roots plus these.
func addRegistryCAFlag(f *pflag.FlagSet, cas *[]string) {
	f.StringSliceVar(cas, "registry-ca", envList("VM_MANAGER_REGISTRY_CA"), "PEM file of a CA certificate the registry's TLS certificate may chain to besides the system roots, for a registry under a private CA (a lab's, a mirror's); repeatable. The registry is always reached over HTTPS (VM_MANAGER_REGISTRY_CA, comma-separated)")
}

func newImageCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "image",
		Short: "Image catalog operations",
	}
	cmd.AddCommand(newImagePullCmd(), newImagePushCmd(), newImageKeygenCmd(), newImageTrustCmd(), newImageGoldenCmd(), newImageEnrollCmd())
	return cmd
}

func newImagePullCmd() *cobra.Command {
	o := &imageArtifactOptions{}
	cmd := &cobra.Command{
		Use:   "pull <reference>",
		Short: "Fetch a published guest image artifact into the image directory",
		Long: `Fetch the guest image artifact <registry>/<repository>:<tag> (or @<digest>) — the
UKIs, disks, policy.json and sysupdate tree ` + "`vm-manager image push`" + ` published — into
the image directory the server reads. A directory that already holds that artifact
(by manifest digest, recorded in ` + guestimage.MarkerFile + `) is left as it is, golden PCR
values recorded since included; another digest replaces its contents. Registry
credentials come from the Docker config ($DOCKER_CONFIG/config.json or
~/.docker/config.json) when one exists; without one the pull is anonymous.

Before it writes anything, the pull requires a valid signature of the artifact by a
signer this binary trusts (` + "`vm-manager image trust`" + `), always:
- a vm-manager release: cosign keyless, a certificate issued to the CircleCI project of
  giantswarm/vm-manager on a v* tag (and on the tag the reference names, when it names
  one), logged in Sigstore's transparency log; the Sigstore trust root comes from its TUF
  repository (tuf-repo-cdn.sigstore.dev);
- a local build, signed at push with a build key (` + "`image push --sign-key`" + `), when this
  binary was built from source to trust that key. A released vm-manager trusts no build
  key, and no flag or environment variable adds a signer.
An unsigned artifact, or one signed by anybody else, is refused.

The pod runs this as its init container.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := guestimage.Pull(cmd.Context(), args[0], o.dir(), o.options())
			if err != nil {
				return err
			}
			verb := "already present"
			if res.Fetched {
				verb = "pulled"
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s %s (%s, %d files) in %s\n", verb, args[0], res.Descriptor.Digest, res.Files, o.dir())
			return nil
		},
	}
	o.addFlags(cmd.Flags())
	return cmd
}

func newImagePushCmd() *cobra.Command {
	o := &imageArtifactOptions{}
	var signKey string
	cmd := &cobra.Command{
		Use:   "push <reference>",
		Short: "Publish the image directory as a guest image artifact",
		Long: `Publish the guest image in the image directory (` + "`make -C images`" + ` output: every
<id>_<version>.efi with its .raw disk, .roothash, .crt and .repart.d/, policy.json and the
sysupdate tree — nothing else of a build directory) as the OCI artifact
<registry>/<repository>:<tag>. Registry credentials come from the Docker config
($DOCKER_CONFIG/config.json or ~/.docker/config.json). The release pipeline pushes
one per release and signs it with cosign keyless; a lab pushes a local build to its
own registry and signs it with --sign-key, the build key ` + "`image keygen`" + ` made, which
only a vm-manager built from source with that key trusts.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts := o.options()
			if signKey != "" {
				data, err := os.ReadFile(signKey) //nolint:gosec // G304: the key the operator names
				if err != nil {
					return fmt.Errorf("--sign-key: %w", err)
				}
				if opts.SigningKey, err = guestimage.ParseSigningKey(data); err != nil {
					return fmt.Errorf("--sign-key %s: %w", signKey, err)
				}
			}
			desc, err := guestimage.Push(cmd.Context(), o.dir(), args[0], opts)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "pushed %s (%s)\n", args[0], desc.Digest)
			return nil
		},
	}
	o.addFlags(cmd.Flags())
	cmd.Flags().StringVar(&signKey, "sign-key", envOr("VM_MANAGER_GUEST_IMAGE_SIGNING_KEY", ""), "PEM ECDSA P-256 build key to sign a local build with (`vm-manager image keygen`); the release signs with cosign keyless instead (VM_MANAGER_GUEST_IMAGE_SIGNING_KEY)")
	return cmd
}

func newImageKeygenCmd() *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Make a build key that signs local guest image builds",
		Long: `Write a new ECDSA P-256 build key to <dir>/dev-signing.key (PEM PKCS#8, mode 0600)
and its public key to <dir>/dev-signing.pub. ` + "`image push --sign-key`" + ` signs a local build
with the key; ` + "`make`" + ` compiles the public key into the vm-manager it builds from source,
which then accepts what the key signed. A released vm-manager never trusts it. An
existing key is kept.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			key := filepath.Join(dir, "dev-signing.key")
			pub := filepath.Join(dir, "dev-signing.pub")
			if _, err := os.Stat(key); err == nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "kept the build key %s\n", key)
				return nil
			}
			keyPEM, pubPEM, err := guestimage.GenerateSigningKey()
			if err != nil {
				return err
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(key, keyPEM, 0o600); err != nil {
				return err
			}
			if err := os.WriteFile(pub, pubPEM, 0o644); err != nil { //nolint:gosec // G306: a public key
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "wrote the build key %s and its public key %s\n", key, pub)
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", defaultBuildKeyDir(), "Directory of the build key")
	return cmd
}

// defaultBuildKeyDir is $XDG_STATE_HOME/vm-manager, ~/.local/state/vm-manager
// without it: where `make` looks for the public key it compiles in.
func defaultBuildKeyDir() string {
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "vm-manager")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "vm-manager"
	}
	return filepath.Join(home, ".local", "state", "vm-manager")
}

func newImageTrustCmd() *cobra.Command {
	var output string
	cmd := &cobra.Command{
		Use:   "trust",
		Short: "Print whose guest image signatures this vm-manager accepts",
		Long: `Print the signers ` + "`image pull`" + ` accepts: the release identity always, and the build
keys this binary was built from source to trust, by fingerprint (the SHA-256 of the
public key's PKIX DER). A released vm-manager lists no build key. -o json prints
{"release": "...", "keys": ["<fingerprint>", ...]}.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			trust, err := guestimage.BuildTrust()
			if err != nil {
				return err
			}
			keys := make([]string, 0, len(trust.Keys))
			for _, k := range trust.Keys {
				fp, err := guestimage.Fingerprint(k)
				if err != nil {
					return err
				}
				keys = append(keys, fp)
			}
			if output == "json" {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"release": trust.Release.String(), "keys": keys})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "release: %s\n", trust.Release)
			if len(keys) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "build keys: none")
			}
			for _, k := range keys {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "build key: %s\n", k)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "text", "text or json")
	return cmd
}

func newImageEnrollCmd() *cobra.Command {
	var cert string
	cmd := &cobra.Command{
		Use:   "enroll <ovmf-vars-file> --cert <file>",
		Short: "Enroll an image's signing certificate as the Secure Boot keys of an OVMF variable store",
		Long: `Write the first certificate of --cert (PEM or DER; an image's <id>_<version>.crt) as
PK and KEK and all of them as db of the OVMF variable store <ovmf-vars-file>,
replacing what the three held, and remove dbx, dbt, dbr, SecureBootEnable and
CustomMode. What vm-manager does to a VM's variable store before every start of
its QEMU: the firmware (firmware/README.md) starts with Secure Boot on and runs
only the boot loader and UKI the image's key signed, and the guest kernel takes
db onto its platform keyring and checks the image's dm-verity root hash
signatures and its IPE policy against it. ` + "`make -C images smoke-boot`" + ` uses it
for the NVRAM template it hands systemd-vmspawn.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			certs, err := uefivars.ReadCertificates(cert)
			if err != nil {
				return fmt.Errorf("--cert %s: %w", cert, err)
			}
			changes, err := uefivars.EnrollSecureBoot(args[0], uefivars.SecureBootKeys{PK: certs[0], KEK: certs[0], DB: certs})
			if err != nil {
				return err
			}
			for _, c := range certs {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "enrolled %q as the Secure Boot keys of %s\n", c.Subject.String(), args[0])
			}
			if len(changes) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "the store already held it, nothing changed")
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "changed: %s\n", strings.Join(changes, ", "))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&cert, "cert", "", "Certificate file to enroll (PEM or DER)")
	_ = cmd.MarkFlagRequired("cert")
	return cmd
}

// writeGolden sets golden.sha256 and golden_firmware in the policy file, or
// removes both when golden is nil, keeping every other field, and validates
// the result before replacing the file.
func writeGolden(path string, golden map[int]string, fw *attest.Firmware) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- the path comes from the image catalog.
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if golden == nil {
		delete(doc, "golden")
		delete(doc, "golden_firmware")
	} else {
		if doc["golden"], err = json.Marshal(map[string]map[int]string{attest.Bank: golden}); err != nil {
			return err
		}
		if doc["golden_firmware"], err = json.Marshal(fw); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if _, err := attest.ParsePolicy(data); err != nil {
		return fmt.Errorf("%s would not be a valid policy: %w", path, err)
	}
	tmp := path + ".tmp"
	// The policy holds public measurements and is read by whoever runs the
	// server, possibly another user than the one recording it.
	if err := os.WriteFile(tmp, append(data, '\n'), 0o644); err != nil { // #nosec G306 -- public data, see above.
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func indexes(golden map[int]string) string {
	parts := make([]string, 0, len(golden))
	for _, i := range attest.GoldenIndexes {
		if _, ok := golden[i]; ok {
			parts = append(parts, fmt.Sprint(i))
		}
	}
	return strings.Join(parts, ",")
}
