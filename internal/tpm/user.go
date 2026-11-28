package tpm

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/giantswarm/vm-manager/internal/runtime/proc"
)

// handOver makes the state directory u's, 0700. A directory u owns already
// is left as it is: its contents are u's to manage, and vm-manager does not
// walk a tree another user can change. One owned by anybody else (root's,
// from before swtpm ran as a VM user, or an earlier identity's) is handed
// over with its contents, refusing what swtpm never creates there: symbolic
// links, and files with more than one link, which could be another file's
// name planted in the tree.
func handOver(dir string, u *proc.Identity) error {
	st, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("tpm state dir: %w", err)
	}
	if !st.IsDir() {
		return fmt.Errorf("tpm state dir %s is not a directory", dir)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("tpm state dir %s: no owner", dir)
	}
	uid, gid := int(u.UID), int(u.GID)
	if sys.Uid != u.UID || sys.Gid != u.GID {
		if err := chownTree(dir, uid, gid); err != nil {
			return fmt.Errorf("hand tpm state dir %s to uid %d: %w", dir, uid, err)
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory: its user must enter it
		return fmt.Errorf("tpm state dir: %w", err)
	}
	return nil
}

// chownTree hands dir and everything below it to uid:gid. Every operation
// goes through an os.Root on dir, so a directory swapped for a symbolic link
// during the walk leads nowhere outside it.
func chownTree(dir string, uid, gid int) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := root.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%w: symbolic link %s", errForeignState, path)
		}
		if s, ok := info.Sys().(*syscall.Stat_t); ok && !info.IsDir() && s.Nlink > 1 {
			return fmt.Errorf("%w: %s has %d links", errForeignState, path, s.Nlink)
		}
		return root.Lchown(path, uid, gid)
	})
}

// errForeignState is an entry in a state directory that swtpm did not
// create.
var errForeignState = errors.New("unexpected entry in the tpm state dir")

// inside reports whether path lies in dir (or is dir).
func inside(dir, path string) bool {
	if path == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(dir), filepath.Clean(path))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
