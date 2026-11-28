package vm

import (
	"os"
	"sync"
)

// Ownership is one call of own.
type Ownership struct {
	Path     string
	UID, GID int
	Mode     os.FileMode
}

// RecordOwnership replaces own, which needs root, with a recorder for the
// rest of the test; the returned func lists the calls so far.
func RecordOwnership(t interface{ Cleanup(func()) }) func() []Ownership {
	var mu sync.Mutex
	var calls []Ownership
	prev := own
	own = func(path string, uid, gid int, mode os.FileMode) error {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, Ownership{Path: path, UID: uid, GID: gid, Mode: mode})
		return nil
	}
	t.Cleanup(func() { own = prev })
	return func() []Ownership {
		mu.Lock()
		defer mu.Unlock()
		return append([]Ownership(nil), calls...)
	}
}

// NetworkGID is the group of the network's socket under UIDBase.
func (s *Service) NetworkGID(name string) uint32 { return s.networkGID(name) }
