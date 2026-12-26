package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/dracula-q/protoM/internal/config"
)

func newUser(name string) config.NamedUser {
	u := config.NamedUser{Name: name}
	rand.Read(u.Keys.ID[:])
	rand.Read(u.Keys.PSK[:])
	return u
}

// Lock the directory, whose inode stays the same across replacements of users.json.
// Closing the descriptor releases the lock, including when the command exits.
func lockUserDir(dir string) (*os.File, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func editUsers(path, add, remove string) error {
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	dir, err := lockUserDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()

	users, err := config.LoadNamedUsers(path)
	if err != nil {
		return err
	}
	name := add
	if remove != "" {
		name = remove
	}
	if err := config.ValidateUserName(name); err != nil {
		return err
	}
	i := slices.IndexFunc(users, func(u config.NamedUser) bool { return u.Name == name })
	if remove != "" {
		if i < 0 {
			return fmt.Errorf("no user named %q", name)
		}
		users = slices.Delete(users, i, i+1)
	} else {
		if i >= 0 {
			return fmt.Errorf("user %q already exists", name)
		}
		u := newUser(name)
		if slices.ContainsFunc(users, func(existing config.NamedUser) bool { return existing.Keys.ID == u.Keys.ID }) {
			return fmt.Errorf("generated a duplicate user ID; retry -add-user")
		}
		users = append(users, u)
	}

	entries := make([]config.UserEntry, len(users))
	for i, u := range users {
		entries[i] = u.Entry()
	}
	return replaceUsers(path, entries, dir)
}

func replaceUsers(path string, entries []config.UserEntry, dir *os.File) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir.Name(), ".protom-users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	// An administrator may edit a file owned by the service account. Preserve
	// ownership when running as root; best-effort for non-root group admins.
	if owner, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := tmp.Chown(int(owner.Uid), int(owner.Gid)); err != nil && os.Geteuid() == 0 {
			return err
		}
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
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
