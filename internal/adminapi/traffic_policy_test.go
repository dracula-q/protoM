package adminapi

import (
	"path/filepath"
	"testing"

	"github.com/dracula-q/protoM/internal/config"
	"github.com/dracula-q/protoM/internal/transport"
)

func TestTrafficCheckpointWithoutListeners(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	user := config.NamedUser{Name: "offline", QuotaBytes: 100, Disabled: true}
	user.Keys.ID[0] = 1
	user.Keys.PSK[0] = 2
	if err := config.SaveNamedUsers(path, []config.NamedUser{user}); err != nil {
		t.Fatal(err)
	}
	snap := transport.ServerMetricsSnapshot{Users: []transport.UserMetricsSnapshot{{ID: user.Keys.ID, UploadBytes: 80, DownloadBytes: 20}}}
	if err := PersistTraffic(path, snap); err != nil {
		t.Fatal(err)
	}
	saved, err := config.LoadNamedUsers(path)
	user.UploadBytes = 80
	user.DownloadBytes = 20
	if err != nil || len(saved) != 1 || saved[0] != user {
		t.Fatalf("checkpoint lost traffic or policy: %v", err)
	}
}

func TestPublicSubscriptionRequiresTLS(t *testing.T) {
	cfg := Config{SubListen: "0.0.0.0:8443", UsersFile: "users.json"}
	if ValidateStaticConfig(cfg) == nil {
		t.Fatal("public HTTP accepted")
	}
	cfg.SubListen = "127.0.0.1:8443"
	if err := ValidateStaticConfig(cfg); err != nil {
		t.Fatal(err)
	}
}
