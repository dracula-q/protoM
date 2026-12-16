package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const okHex = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"

func clientBody(extra string) string {
	return `{"socks5":"127.0.0.1:1080","links":["` + testLink().String() + `"]` + extra + `}`
}

func TestLoadClientValidation(t *testing.T) {
	if _, err := LoadClient(write(t, "c.json", clientBody(""))); err != nil {
		t.Fatalf("valid client config rejected: %v", err)
	}
	if _, err := LoadClient(write(t, "c.json", `{"socks5":"127.0.0.1:1080"}`)); err == nil {
		t.Fatal("no links accepted")
	}
	if _, err := LoadClient(write(t, "c.json", `{"links":["`+testLink().String()+`"]}`)); err == nil {
		t.Fatal("missing socks5 accepted")
	}
	if _, err := LoadClient(write(t, "c.json", clientBody(`,"rotation":{"grace_sec":-1}`))); err == nil {
		t.Fatal("negative grace accepted")
	}
}

func TestRotationStreamsOneAllowed(t *testing.T) {
	// streams=1 means one stream per connection: maximum stealth,
	// maximum churn. It is a conscious operator choice, not an error.
	if _, err := LoadClient(write(t, "c.json", clientBody(`,"rotation":{"streams":1}`))); err != nil {
		t.Fatalf("rotation.streams=1 rejected: %v", err)
	}
}

func TestLoadUsers(t *testing.T) {
	one := `[{"id":"0011223344556677","psk":"` + okHex + `"}]`
	users, err := LoadUsers(write(t, "users.json", one))
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 {
		t.Fatalf("expected 1 user, got %d", len(users))
	}

	dup := one[:len(one)-1] + `,{"id":"0011223344556677","psk":"` + okHex + `"}]`
	if _, err := LoadUsers(write(t, "users.json", dup)); err == nil {
		t.Fatal("duplicate user id accepted")
	}
	if users, err := LoadUsers(write(t, "users.json", `[]`)); err != nil || len(users) != 0 {
		t.Fatal("valid empty user list must revoke every user")
	}
}

func TestLoadServer(t *testing.T) {
	path := write(t, "s.json", `{"listen":"0.0.0.0:443","epoch":"2026-11"}`)
	cfg, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	if dir := filepath.Dir(path); cfg.SecretFile != filepath.Join(dir, "dialect.secret") || cfg.UsersFile != filepath.Join(dir, "users.json") {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if _, err := LoadServer(write(t, "s.json", `{"listen":"0.0.0.0:443"}`)); err == nil {
		t.Fatal("missing epoch accepted")
	}
}

func TestLoadSecretFile(t *testing.T) {
	if _, err := LoadSecret(write(t, "dialect.secret", okHex+"\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSecret(write(t, "dialect.secret", "tooshort")); err == nil {
		t.Fatal("short secret accepted")
	}
}

func TestServerDefaults(t *testing.T) {
	path := write(t, "s.json", `{"listen":"0.0.0.0:443","epoch":"e","users_file":"/etc/protom/users.json"}`)
	c, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	// Relative files sit next to the config; absolute ones stay as given.
	dir := filepath.Dir(path)
	if c.ReplayFile != filepath.Join(dir, "replay.cache") || c.SecretFile != filepath.Join(dir, "dialect.secret") {
		t.Fatalf("defaults not next to the config: %q, %q", c.ReplayFile, c.SecretFile)
	}
	if c.UsersFile != "/etc/protom/users.json" {
		t.Fatalf("absolute users_file changed to %q", c.UsersFile)
	}
	if _, err := LoadServer(write(t, "s.json", `{"listen":"0.0.0.0:443","epoch":"e","max_pending":-1}`)); err == nil {
		t.Fatal("negative max_pending accepted")
	}
}

func TestUnknownSettingsAndTrailingData(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"listen":":443","epoch":"e","max_conn":2}`, "max_conn"},
		{`{"listen":":443","epoch":"e","rotation":{"stream":4}}`, "stream"},
		{`{"listen":":443","epoch":"e","rotation":{"hold_ms":10}}`, "hold_ms"},
		{`{"listen":":443","epoch":"e"} {}`, "unexpected data"},
	} {
		if _, err := LoadServer(write(t, "server.json", tc.body)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("expected error mentioning %q, got %v", tc.want, err)
		}
	}
	if _, err := LoadClient(write(t, "client.json", clientBody(`,"balance":{"acive":2}`))); err == nil || !strings.Contains(err.Error(), "acive") {
		t.Fatalf("unknown client field: %v", err)
	}
	c, err := LoadClient(write(t, "client.json", clientBody(`,"rotation":{"hold_ms":10}`)))
	if err != nil || c.Rotation.HoldMs != 10 {
		t.Fatalf("valid client hold_ms: %v", err)
	}
}

func TestDuplicateJSONKeysRejected(t *testing.T) {
	cases := []struct {
		name string
		fn   func(string) error
		body string
	}{
		{
			"server top-level",
			func(p string) error { _, err := LoadServer(p); return err },
			`{"listen":":443","epoch":"e","epoch":"e2"}`,
		},
		{
			"server case-variant",
			func(p string) error { _, err := LoadServer(p); return err },
			`{"listen":":443","Listen":":444","epoch":"e"}`,
		},
		{
			"server nested rotation",
			func(p string) error { _, err := LoadServer(p); return err },
			`{"listen":":443","epoch":"e","rotation":{"streams":4,"streams":8}}`,
		},
		{
			"client top-level",
			func(p string) error { _, err := LoadClient(p); return err },
			`{"socks5":"127.0.0.1:1080","socks5":"127.0.0.1:1081","links":["` + testLink().String() + `"]}`,
		},
		{
			"users entry",
			func(p string) error { _, err := LoadUsers(p); return err },
			`[{"id":"0011223344556677","id":"0011223344556678","psk":"` + okHex + `"}]`,
		},
	}
	for _, tc := range cases {
		err := tc.fn(write(t, "dup.json", tc.body))
		if err == nil || !strings.Contains(err.Error(), "duplicate JSON key") {
			t.Errorf("%s: got %v, want duplicate JSON key error", tc.name, err)
		}
	}
}

func TestNumericUpperBounds(t *testing.T) {
	serverBad := []string{
		`{"listen":":443","epoch":"e","epoch_days":99999}`,
		`{"listen":":443","epoch":"e","max_conns":999999}`,
		`{"listen":":443","epoch":"e","max_pending":999999}`,
		`{"listen":":443","epoch":"e","dial_timeout_sec":9999}`,
		`{"listen":":443","epoch":"e","idle_junk_sec":999999}`,
		`{"listen":":443","epoch":"e","rotation":{"streams":99999}}`,
		`{"listen":":443","epoch":"e","rotation":{"bytes":2000000000}}`,
		`{"listen":":443","epoch":"e","rotation":{"sec":99999999}}`,
		`{"listen":":443","epoch":"e","rotation":{"grace_sec":999999}}`,
	}
	for _, body := range serverBad {
		if _, err := LoadServer(write(t, "s.json", body)); err == nil {
			t.Errorf("server accepted out-of-range config: %s", body)
		}
	}
	clientBad := []string{
		clientBody(`,"balance":{"active":99999}`),
		clientBody(`,"idle_reap_sec":999999`),
		clientBody(`,"idle_junk_sec":999999`),
		clientBody(`,"rotation":{"hold_ms":99999}`),
	}
	for _, body := range clientBad {
		if _, err := LoadClient(write(t, "c.json", body)); err == nil {
			t.Errorf("client accepted out-of-range config: %s", body)
		}
	}
}

func TestClientAuthAndListenConflicts(t *testing.T) {
	// Username with ':' is incompatible with HTTP Basic Auth.
	if _, err := LoadClient(write(t, "c.json", clientBody(`,"socks5_auth":{"username":"bad:user","password":"pw"}`))); err == nil {
		t.Fatal("username with ':' accepted")
	}
	if _, err := LoadClient(write(t, "c.json", clientBody(`,"socks5_auth":{"username":"okuser","password":"ok:pw"}`))); err != nil {
		t.Fatalf("password with ':' should be allowed: %v", err)
	}

	// Conflicting socks5 and http listen addresses.
	conflicts := [][2]string{
		{"127.0.0.1:1080", "127.0.0.1:1080"},
		{"[::1]:1080", "[0:0:0:0:0:0:0:1]:1080"},
		{":1080", "127.0.0.1:1080"},
		{"0.0.0.0:1080", "127.0.0.1:1080"},
		{"[::]:1080", "127.0.0.1:1080"},
	}
	for _, pair := range conflicts {
		body := `{"socks5":"` + pair[0] + `","http":"` + pair[1] + `","links":["` + testLink().String() + `"]}`
		if _, err := LoadClient(write(t, "c.json", body)); err == nil {
			t.Errorf("conflict not detected for socks5=%s http=%s", pair[0], pair[1])
		}
	}

	// Non-conflicting pairs must succeed.
	okPairs := [][2]string{
		{"127.0.0.1:1080", "127.0.0.1:8080"},
		{"127.0.0.1:0", "127.0.0.1:0"},
		{"127.0.0.1:1080", "[::1]:1080"},
	}
	for _, pair := range okPairs {
		body := `{"socks5":"` + pair[0] + `","http":"` + pair[1] + `","links":["` + testLink().String() + `"]}`
		if _, err := LoadClient(write(t, "c.json", body)); err != nil {
			t.Errorf("valid pair rejected (%s, %s): %v", pair[0], pair[1], err)
		}
	}
}
