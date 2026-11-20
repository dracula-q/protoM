package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"protom/internal/config"
)

func TestLinkAddress(t *testing.T) {
	for _, c := range []struct {
		public, listen, server string
		lo, hi                 int
		ok                     bool
	}{
		{"203.0.113.10", "0.0.0.0:443", "203.0.113.10:443", 0, 0, true},
		{"203.0.113.10:8443", "0.0.0.0:443", "203.0.113.10:8443", 0, 0, true}, // behind port forwarding
		{"203.0.113.10", "0.0.0.0:20000-20100", "203.0.113.10:20000", 20000, 20100, true},
		{"2001:db8::1", "[::]:443", "[2001:db8::1]:443", 0, 0, true},
		{"203.0.113.10:443", "0.0.0.0:20000-20100", "", 0, 0, false},
		{"203.0.113.10", "0.0.0.0:0", "", 0, 0, false},
	} {
		server, lo, hi, err := linkAddress(c.public, c.listen)
		if (err == nil) != c.ok || server != c.server || lo != c.lo || hi != c.hi {
			t.Errorf("%s with %s: %s %d %d %v", c.public, c.listen, server, lo, hi, err)
		}
	}
}

// -init makes a ready folder: secrets and a starter config that loads, next
// to the config path; it never overwrites.
func TestInitMakesAFolder(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "server.json")
	if err := initFiles(cfg); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"dialect.secret", "users.json", "server.json"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", f, st.Mode().Perm())
		}
	}
	c, err := config.LoadServer(cfg)
	if err != nil {
		t.Fatalf("starter config does not load: %v", err)
	}
	if _, err := config.LoadUsers(c.UsersFile); err != nil {
		t.Fatal(err)
	}
	if !c.NoShield() {
		t.Fatal("new installations must start with the shield disabled")
	}
	secret, err := config.LoadSecret(c.SecretFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		c.OpeningShield = &enabled
		var output bytes.Buffer
		if err := printLinks(&output, c, secret, "example.org", "", ""); err != nil {
			t.Fatal(err)
		}
		link, err := config.ParseLink(output.String())
		if err != nil || link.NoShield == enabled {
			t.Fatalf("opening_shield=%t: link gives NoShield=%t, err=%v", enabled, link.NoShield, err)
		}
	}
	if err := initFiles(cfg); err == nil {
		t.Fatal("a second -init overwrote the secrets")
	}

	// An existing config is kept.
	dir2 := t.TempDir()
	cfg2 := filepath.Join(dir2, "server.json")
	os.WriteFile(cfg2, []byte("mine"), 0o600)
	if err := initFiles(cfg2); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cfg2); string(b) != "mine" {
		t.Fatal("-init overwrote an existing config")
	}
}

func TestUnitText(t *testing.T) {
	root := unitText("/root/protoM/protom-server", "/root/protoM/server.json", "")
	for _, want := range []string{
		"WorkingDirectory=/root/protoM\n",
		"ExecStart=/root/protoM/protom-server -config /root/protoM/server.json\n",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
		"ProtectHome=read-only\n",
		"ReadWritePaths=/root/protoM\n",
	} {
		if !strings.Contains(root, want) {
			t.Errorf("root unit lacks %q:\n%s", want, root)
		}
	}
	if strings.Contains(root, "User=") {
		t.Error("root-owned folder got a User= line")
	}
	opt := unitText("/opt/protom/protom-server", "/opt/protom/server.json", "protom")
	for _, want := range []string{"User=protom\n", "AmbientCapabilities=CAP_NET_BIND_SERVICE\n", "ProtectHome=true\n"} {
		if !strings.Contains(opt, want) {
			t.Errorf("user unit lacks %q:\n%s", want, opt)
		}
	}
}

func TestInitKeepsPartialInstallation(t *testing.T) {
	for _, existing := range []string{"users.json", "dialect.secret"} {
		t.Run(existing, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, existing)
			if err := os.WriteFile(path, []byte("keep these keys"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := initFiles(filepath.Join(dir, "server.json")); err == nil {
				t.Fatal("initialized over existing keys")
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "keep these keys" {
				t.Fatal("existing file changed")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Fatal("partial files left after failure")
			}
		})
	}
}

func TestInitRollsBackOnConfigFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "server.json")
	if err := os.Mkdir(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	if err := initFiles(cfg); err == nil {
		t.Fatal("accepted directory as configuration file")
	}
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	if err := initFiles(cfg); err != nil {
		t.Fatalf("retry after fixing config: %v", err)
	}
}
