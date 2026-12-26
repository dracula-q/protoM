package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dracula-q/protoM/internal/netx"
)

func TestLoadServerOutboundSOCKS5ValidationAndRedaction(t *testing.T) {
	writeCfg := func(t *testing.T, outbound string) string {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "server.json")
		raw := `{"listen":"127.0.0.1:443","epoch":"2026-test","outbound_socks5":` + `"` + outbound + `"` + `}`
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	for _, valid := range []string{
		"",
		"127.0.0.1:1080",
		"[::1]:1080",
		"socks5://127.0.0.1:1080",
		"socks5://warpuser:s3cr3t@127.0.0.1:1080",
		"socks5://warpuser:s3cr3t@[::1]:1080",
	} {
		t.Run("valid_"+valid, func(t *testing.T) {
			cfg, err := LoadServer(writeCfg(t, valid))
			if err != nil {
				t.Fatalf("LoadServer(%q) unexpected error: %v", valid, err)
			}
			if cfg.OutboundSOCKS5 != valid {
				t.Fatalf("OutboundSOCKS5 = %q, want %q", cfg.OutboundSOCKS5, valid)
			}
		})
	}

	ep, err := netx.ParseSOCKS5Endpoint("socks5://warpuser:s3cr3t@127.0.0.1:1080")
	if err != nil {
		t.Fatalf("ParseSOCKS5Endpoint: %v", err)
	}
	redacted := ep.Redacted()
	if strings.Contains(redacted, "warpuser") || strings.Contains(redacted, "s3cr3t") || !strings.Contains(redacted, "127.0.0.1:1080") {
		t.Fatalf("unexpected Redacted() output: %q", redacted)
	}

	for _, bad := range []string{
		"http://127.0.0.1:1080",
		"socks4://127.0.0.1:1080",
		"socks5://:1080",
		"socks5://secretuser:supersecretpass@127.0.0.1:0",
		"socks5://secretuser:supersecretpass@127.0.0.1:70000",
		"socks5://secretuser:supersecretpass@127.0.0.1:1080/badpath",
		"socks5://secretuser:supersecretpass@127.0.0.1:1080?q=1",
		"127.0.0.1",
		"127.0.0.1:0",
		":1080",
		"secretuser:supersecretpass@127.0.0.1:1080",
	} {
		t.Run("invalid_"+bad, func(t *testing.T) {
			_, err := LoadServer(writeCfg(t, bad))
			if err == nil {
				t.Fatalf("LoadServer(%q) expected error, got nil", bad)
			}
			if strings.Contains(err.Error(), "supersecretpass") || strings.Contains(err.Error(), "secretuser") {
				t.Fatalf("error leaked credentials: %v", err)
			}
		})
	}
}
