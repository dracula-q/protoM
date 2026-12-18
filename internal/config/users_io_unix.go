//go:build unix

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
)

// UpdateNamedUsers performs a locked read-modify-write of path under the
// parent directory's exclusive advisory flock, ensuring concurrent CLI edits
// and Admin API mutations do not clobber each other.
func UpdateNamedUsers(path string, fn func(users []NamedUser) ([]NamedUser, bool, error)) ([]NamedUser, error) {
	resolved := path
	if target, err := filepath.EvalSymlinks(path); err == nil {
		resolved = target
	}
	dirPath := filepath.Dir(resolved)
	dir, err := os.Open(dirPath)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		return nil, err
	}
	cur, err := LoadNamedUsers(resolved)
	if err != nil {
		return nil, err
	}
	updated, changed, err := fn(cur)
	if err != nil {
		return nil, err
	}
	if !changed {
		return cur, nil
	}
	if err := writeNamedUsersLocked(resolved, updated, dir); err != nil {
		return nil, err
	}
	return updated, nil
}

// SaveNamedUsers atomically writes users to path using an exclusive advisory
// lock on the parent directory, preserving existing file permissions and
// ownership when possible.
func SaveNamedUsers(path string, users []NamedUser) error {
	resolved := path
	if target, err := filepath.EvalSymlinks(path); err == nil {
		resolved = target
	}
	dirPath := filepath.Dir(resolved)
	dir, err := os.Open(dirPath)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	return writeNamedUsersLocked(resolved, users, dir)
}

func writeNamedUsersLocked(path string, users []NamedUser, dir *os.File) error {
	entries := make([]UserEntry, len(users))
	for i, u := range users {
		entries[i] = u.Entry()
	}

	mode := os.FileMode(0o600)
	var owner *syscall.Stat_t
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			owner = st
		}
	}

	tmp, err := os.CreateTemp(dir.Name(), ".protom-users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	if owner != nil {
		// Best effort if not running as root; preserves service account ownership when invoked as root.
		_ = tmp.Chown(int(owner.Uid), int(owner.Gid))
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(entries); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return dir.Sync()
}
