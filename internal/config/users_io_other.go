//go:build !unix

package config

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// UpdateNamedUsers performs a read-modify-write of path.
func UpdateNamedUsers(path string, fn func(users []NamedUser) ([]NamedUser, bool, error)) ([]NamedUser, error) {
	cur, err := LoadNamedUsers(path)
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
	if err := SaveNamedUsers(path, updated); err != nil {
		return nil, err
	}
	return updated, nil
}

// SaveNamedUsers atomically writes users to path.
func SaveNamedUsers(path string, users []NamedUser) error {
	entries := make([]UserEntry, len(users))
	for i, u := range users {
		entries[i] = u.Entry()
	}
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".protom-users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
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
	return os.Rename(tmp.Name(), path)
}
