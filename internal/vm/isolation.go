package vm

import (
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"

	"github.com/giantswarm/vm-manager/internal/images"
	"github.com/giantswarm/vm-manager/internal/runtime/proc"
	"github.com/giantswarm/vm-manager/internal/runtime/qemu"
)

// Per-VM users. When vm-manager runs as root (the chart's pod), the QEMU,
// swtpm and vsock backend of every VM run as a user of their own, so a guest
// that takes over its QEMU reaches neither the host nor another VM's disk,
// vTPM state, sockets or files. Options.UIDBase starts the range:
//
//	UIDBase + [0, 2^24)         one uid per VM (VM.UID), its primary group the same number
//	UIDBase + 2^24 + [0, 2^24)  one group per network, from a hash of its name
//
// The default base, 0x70000000, lies in the range systemd leaves unused
// (above its container ranges, below the foreign range at 0x7FFE0000) and
// far above the ranges the kubelet maps into pods with user namespaces. Two
// vm-managers on one host need different bases.
//
// What each process may reach, and nothing more:
//
//	<state>/, vms/, networks/, volumes/, images/   o+x: search, no listing
//	<state>/vms/<id>/                  root:<uid> 0710
//	<state>/vms/<id>/ovmf_vars.fd, console.log, the volume   <uid> 0600
//	<state>/vms/<id>/tpm/, run/        <uid> 0700 (TPM state, QMP and vsock sockets)
//	<state>/networks/<name>/           root:<network gid> 0710
//	<state>/networks/<name>/<n>.sock   root:<uid> 0660 (the VM's port on the network)
//
// QEMU's processes carry the network's group, swtpm's and the backend's
// none: the group lets a VM's QEMU search its network's directory, and its
// own uid opens its own port only, so no VM connects to another VM's port,
// on its network or any other. Everything vm-manager writes as root
// (vm.json, user-data, ssh keys, swtpm.log, qemu.log) stays root's and lies
// in directories the VM's user cannot write.
const (
	// DefaultUIDBase is Options.UIDBase's default.
	DefaultUIDBase uint32 = 0x70000000
	// maxVMUsers is the size of each range above UIDBase.
	maxVMUsers = 1 << 24
	// MaxUIDBase is the highest base whose two ranges stay below the
	// invalid id (uid_t)-1.
	MaxUIDBase uint32 = 0xFFFFFFFE - 2*maxVMUsers
	// MinUIDBase keeps the ranges clear of system and regular users.
	MinUIDBase uint32 = 1 << 16
)

// errNoUID is a full range of per-VM users.
var errNoUID = errors.New("no free per-VM user id left")

// isolated reports whether VMs get users of their own.
func (s *Service) isolated() bool { return s.opts.UIDBase != 0 }

// freeUID is the lowest per-VM uid no VM of this service holds; the caller
// holds s.mu.
func (s *Service) freeUID() (uint32, error) {
	used := make(map[uint32]bool, len(s.vms))
	for _, e := range s.vms {
		used[e.rec.UID] = true
	}
	for i := uint32(0); i < maxVMUsers; i++ {
		if uid := s.opts.UIDBase + i; !used[uid] {
			return uid, nil
		}
	}
	return 0, fmt.Errorf("%w (%d VMs from uid %d)", errNoUID, maxVMUsers, s.opts.UIDBase)
}

// networkGID is the group whose members, the QEMUs of the network's VMs,
// may search the network's directory for their ports. It is derived from
// the name, so it survives restarts without being recorded, and a QEMU that
// a restarted vm-manager reattached reconnects to its recreated port.
func (s *Service) networkGID(name string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	return s.opts.UIDBase + maxVMUsers + h.Sum32()%maxVMUsers
}

// vmUser is the identity the VM's swtpm and vsock backend run as; nil without per-VM users
// and for a record from before them, whose processes run as root.
func (s *Service) vmUser(rec *VM) *proc.Identity {
	if !s.isolated() || rec.UID == 0 {
		return nil
	}
	return &proc.Identity{UID: rec.UID, GID: rec.UID}
}

// qemuUser is the identity the VM's QEMU runs as: swtpm's plus the group of
// its network.
func (s *Service) qemuUser(rec *VM) *proc.Identity {
	u := s.vmUser(rec)
	if u != nil {
		u.Groups = []uint32{s.networkGID(rec.Network)}
	}
	return u
}

// isolate prepares a start of e's processes as the VM's user: a record
// without a uid gets one, and its processes can traverse the directories
// leading to the files they use. The files themselves
// are handed over by the runtime (qemu.Spec.User, tpm.Config.User).
func (s *Service) isolate(e *entry, phase qemu.Phase, img images.Image, netSocket string) error {
	if !s.isolated() {
		return nil
	}
	s.mu.Lock()
	if e.rec.UID == 0 {
		uid, err := s.freeUID()
		if err != nil {
			s.mu.Unlock()
			return err
		}
		e.rec.UID = uid
		if err := s.persist(e); err != nil {
			s.mu.Unlock()
			return err
		}
		s.log.Info("vm gets a user of its own", "id", e.rec.ID, "uid", uid)
	}
	rec := e.rec
	s.mu.Unlock()

	dir := rec.Paths.Dir
	if err := own(dir, 0, int(rec.UID), 0o710); err != nil {
		return fmt.Errorf("vm dir: %w", err)
	}
	if err := s.shareNetwork(netSocket, rec.Network, rec.UID); err != nil {
		return err
	}
	reached := []string{dir, rec.Paths.Volume}
	if phase == qemu.PhaseInstall {
		reached = append(reached, img.UKI, img.Disk)
	}
	for _, p := range reached {
		if p == "" {
			continue
		}
		if err := s.searchable(filepath.Dir(p)); err != nil {
			return err
		}
	}
	return nil
}

// shareNetwork opens a VM's port on its network to that VM's QEMU alone:
// the network's directory root:<network gid> 0710, which the QEMUs of the
// network's VMs may search, and the port's socket root:<uid> 0660, which
// only the VM's own uid opens. The network recreates a port whenever it
// starts or the VM attaches anew, so every start and every reattach of the
// VM applies this again.
func (s *Service) shareNetwork(socket, network string, uid uint32) error {
	if !s.isolated() || socket == "" {
		return nil
	}
	gid := int(s.networkGID(network))
	if err := own(filepath.Dir(socket), 0, gid, 0o710); err != nil {
		return fmt.Errorf("network %q socket directory: %w", network, err)
	}
	if err := own(socket, 0, int(uid), 0o660); err != nil {
		return fmt.Errorf("network %q port: %w", network, err)
	}
	return s.searchable(filepath.Dir(filepath.Dir(socket)))
}

// searchable lets every user search (not list) dir and each directory above
// it up to the state dir; directories outside the state dir are left to the
// operator.
func (s *Service) searchable(dir string) error {
	base := filepath.Clean(s.opts.StateDir)
	for d := filepath.Clean(dir); within(base, d); d = filepath.Dir(d) {
		st, err := os.Stat(d)
		if err != nil {
			return fmt.Errorf("make %s searchable: %w", d, err)
		}
		if st.Mode().Perm()&0o001 == 0 {
			if err := os.Chmod(d, st.Mode().Perm()|0o001); err != nil {
				return fmt.Errorf("make %s searchable: %w", d, err)
			}
		}
		if d == base {
			break
		}
	}
	return nil
}

// own sets the owner and mode of a file or directory vm-manager created in
// a directory the VM's user cannot write; tests that do not run as root
// record the calls instead.
var own = func(path string, uid, gid int, mode os.FileMode) error {
	if err := os.Lchown(path, uid, gid); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// within reports whether path is base or lies below it.
func within(base, path string) bool {
	rel, err := filepath.Rel(base, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
