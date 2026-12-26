package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dracula-q/protoM/internal/config"
)

func TestManageNamedUsersAlongsideLegacyUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts.json")
	legacy := newUser("")
	raw, err := json.Marshal([]config.UserEntry{legacy.Entry()})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}

	// Both independent commands must survive the read/replace sequence.
	errs := make(chan error, 2)
	for _, name := range []string{"Анна", "Bob"} {
		go func() { errs <- editUsers(path, name, "") }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	users, err := config.LoadNamedUsers(path)
	if err != nil || len(users) != 3 || users[0] != legacy {
		t.Fatalf("lost an account or changed its keys: %v", err)
	}
	if err := editUsers(path, "Анна", ""); err == nil {
		t.Fatal("added duplicate name")
	}
	if err := editUsers(path, "", "unknown"); err == nil {
		t.Fatal("removed unknown name")
	}

	cfg := &config.Server{UsersFile: path, Listen: ":443", Epoch: "test"}
	var output bytes.Buffer
	links := func(name string) error {
		output.Reset()
		return printLinks(&output, cfg, [32]byte{}, "example.org", "west", name)
	}
	if err := links(""); err != nil || strings.Count(output.String(), "\n") != 3 {
		t.Fatalf("expected three links: %v", err)
	}
	for _, u := range users[1:] {
		if err := links(u.Name); err != nil {
			t.Fatal(err)
		}
		link, err := config.ParseLink(strings.TrimSpace(output.String()))
		if err != nil || link.UserID != u.Keys.ID || link.PSK != u.Keys.PSK || link.Name != "west" {
			t.Fatal("selected link has incorrect credentials or server name")
		}
	}
	if err := editUsers(path, "", "Анна"); err != nil {
		t.Fatal(err)
	}
	if err := links("Анна"); err == nil || output.Len() != 0 {
		t.Fatal("missing user must not receive any links")
	}
	keys, err := config.LoadUsers(path)
	if err != nil || len(keys) != 2 || keys[0] != legacy.Keys {
		t.Fatalf("unexpected server keys after removal: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("incorrect users file permissions")
	}
}

func TestAddUserAfterLastRemoval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	if err := initFiles(filepath.Join(filepath.Dir(path), "server.json")); err != nil {
		t.Fatal(err)
	}
	if err := editUsers(path, "", "default"); err != nil {
		t.Fatal(err)
	}
	if users, err := config.LoadUsers(path); err != nil || len(users) != 0 {
		t.Fatal("last removal must produce an empty user list")
	}
	if err := editUsers(path, "new user", ""); err != nil {
		t.Fatal(err)
	}
}
