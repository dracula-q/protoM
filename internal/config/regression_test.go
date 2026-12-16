package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseLinkRejectsUnknownParamsAndBadPorts(t *testing.T) {
	good := testLink().String()
	base, frag, _ := strings.Cut(good, "#")
	secret := strings.Split(strings.Split(good, "secret=")[1], "&")[0]
	bad := map[string]string{
		"unknown param":       base + "&shiled=off#" + frag,
		"typo param":          strings.Replace(good, "days=30", "day=30", 1),
		"alpha port":          strings.Replace(good, "203.0.113.10:20000", "203.0.113.10:abc", 1),
		"zero port":           strings.Replace(good, "203.0.113.10:20000", "203.0.113.10:0", 1),
		"bad via port":        strings.Replace(good, "198.51.100.1%3A443", "198.51.100.1%3A99999", 1),
		"malformed via %ZZ":   strings.Replace(good, "198.51.100.1%3A443", "198.51.100.1%ZZ443", 1),
		"malformed query %ZZ": base + "&%ZZ=1#" + frag,
		"duplicate via":       base + "&via=198.51.100.2:443#" + frag,
		"duplicate days":      base + "&days=10#" + frag,
		"duplicate shield":    base + "&shield=off#" + frag,
		"empty via":           strings.Replace(good, "via=198.51.100.1%3A443%2C%5B2001%3Adb8%3A%3A1%5D%3A8443", "via=", 1),
		"empty ports":         strings.Replace(good, "ports=20000-20100", "ports=", 1),
		"empty days":          strings.Replace(good, "days=30", "days=", 1),
		"empty shield":        strings.Replace(good, "shield=off", "shield=", 1),
	}
	for name, s := range bad {
		_, err := ParseLink(s)
		if err == nil {
			t.Errorf("%s: unexpectedly accepted", name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: error leaked secret: %v", name, err)
		}
	}
}

func TestClientHTTPAndSOCKS5AuthValidation(t *testing.T) {
	link := `"links":["` + testLink().String() + `"]`
	c, err := LoadClient(write(t, "c.json", `{"socks5":"127.0.0.1:1080","http":"127.0.0.1:8080","socks5_auth":{"username":"u","password":"p"},`+link+`}`))
	if err != nil {
		t.Fatalf("valid config failed: %v", err)
	}
	if c.HTTP != "127.0.0.1:8080" || c.SOCKS5Auth == nil || c.SOCKS5Auth.Username != "u" {
		t.Fatalf("unexpected parsed fields: %+v", c)
	}
	for name, body := range map[string]string{
		"bad socks5":     `{"socks5":"not-a-hostport",` + link + `}`,
		"bad http":       `{"socks5":"127.0.0.1:1080","http":"bad",` + link + `}`,
		"empty password": `{"socks5":"127.0.0.1:1080","socks5_auth":{"username":"u","password":""},` + link + `}`,
	} {
		if _, err := LoadClient(write(t, "c.json", body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Regression for BUG-01: overlapping config/secret/users/replay paths (via
// relative paths, symlinks or hardlinks) must be rejected before any write.
func TestServerFilePathConflictsRejected(t *testing.T) {
	dir := t.TempDir()
	users := filepath.Join(dir, "users.json")
	secret := filepath.Join(dir, "dialect.secret")
	if err := os.WriteFile(users, []byte("[]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte(okHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symToUsers := filepath.Join(dir, "replay-sym.cache")
	if err := os.Symlink(users, symToUsers); err != nil {
		t.Fatal(err)
	}
	hardToUsers := filepath.Join(dir, "replay-hard.cache")
	if err := os.Link(users, hardToUsers); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling.cache")
	if err := os.Symlink(filepath.Join(dir, "future-users.json"), dangling); err != nil {
		t.Fatal(err)
	}

	cases := map[string]string{
		"replay equals users":          `{"listen":"127.0.0.1:443","epoch":"e","replay_file":"users.json"}`,
		"replay relative to users":     `{"listen":"127.0.0.1:443","epoch":"e","replay_file":"./users.json"}`,
		"replay symlink to users":      `{"listen":"127.0.0.1:443","epoch":"e","replay_file":"replay-sym.cache"}`,
		"replay hardlink to users":     `{"listen":"127.0.0.1:443","epoch":"e","replay_file":"replay-hard.cache"}`,
		"replay equals config":         `{"listen":"127.0.0.1:443","epoch":"e","replay_file":"server.json"}`,
		"secret equals users":          `{"listen":"127.0.0.1:443","epoch":"e","secret_file":"users.json"}`,
		"dangling symlink to users":    `{"listen":"127.0.0.1:443","epoch":"e","users_file":"future-users.json","replay_file":"dangling.cache"}`,
		"users equals replay lockfile": `{"listen":"127.0.0.1:443","epoch":"e","users_file":"replay.cache.lock"}`,
	}
	for name, body := range cases {
		cfgPath := filepath.Join(dir, "server.json")
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadServer(cfgPath); err == nil {
			t.Errorf("%s: conflict was not rejected", name)
		}
	}
}

// Regression for BUG-04: IPv6 pins must canonicalize and reject conflicts.
func TestPinIndexesCanonicalizesIPv6AndRejectsConflicts(t *testing.T) {
	a, b := testLink(), testLink()
	a.Name, b.Name = "home", "fast"
	links := `"links":["` + a.String() + `","` + b.String() + `"]`

	c, err := LoadClient(write(t, "c.json", `{"socks5":"127.0.0.1:1080",`+links+`,"balance":{"pin":{"0:0:0:0:0:0:0:1":"home"}}}`))
	if err != nil {
		t.Fatalf("valid IPv6 pin rejected: %v", err)
	}
	servers, _ := c.Servers()
	pins, err := c.PinIndexes(servers)
	if err != nil || pins["::1"] != 0 {
		t.Fatalf("expected canonical pin ::1 -> 0, got %v, %v", pins, err)
	}

	conflict := `{"socks5":"127.0.0.1:1080",` + links + `,"balance":{"pin":{"::1":"home","0:0:0:0:0:0:0:1":"fast"}}}`
	if _, err := LoadClient(write(t, "c.json", conflict)); err == nil {
		t.Fatal("conflicting IPv6 pins were accepted")
	}
}
