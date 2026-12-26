package adminapi

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dracula-q/protoM/internal/config"
	"github.com/dracula-q/protoM/internal/transport"
)

func TestValidateStaticConfigRejectsMissingTLSFiles(t *testing.T) {
	usersPath, _ := makeInitialUsersFile(t)
	err := ValidateStaticConfig(Config{
		AdminListen: "0.0.0.0:9090",
		Token:       "tok",
		TLSCert:     filepath.Join(t.TempDir(), "missing.crt"),
		TLSKey:      filepath.Join(t.TempDir(), "missing.key"),
		UsersFile:   usersPath,
	})
	if err == nil {
		t.Fatal("expected ValidateStaticConfig to reject missing TLS cert/key files")
	}
}

func TestSlashUsernameAccessibleViaPercentEncodingAndPreservesExternalEdits(t *testing.T) {
	usersPath, seed := makeInitialUsersFile(t)
	seed.Name = "team/alice"
	if err := config.SaveNamedUsers(usersPath, []config.NamedUser{seed}); err != nil {
		t.Fatal(err)
	}
	var secret [32]byte
	rand.Read(secret[:])
	srv, err := transport.NewServer(transport.ServerConfig{
		Accounts:      AccountsFromUsers([]config.NamedUser{seed}),
		DialectSecret: secret,
		Epoch:         "audit-slash",
		Listen:        "127.0.0.1:0",
		AllowPrivate:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	svc, err := New(Config{
		AdminListen: "127.0.0.1:0",
		Token:       "secret-admin-token",
		UsersFile:   usersPath,
		Backend:     srv,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an external CLI -add-user edit to users.json before FlushTraffic/PATCH.
	var external config.NamedUser
	external.Name = "cli-bob"
	rand.Read(external.Keys.ID[:])
	rand.Read(external.Keys.PSK[:])
	if err := config.SaveNamedUsers(usersPath, []config.NamedUser{seed, external}); err != nil {
		t.Fatal(err)
	}

	// PATCH team/alice via %2F must succeed (200) AND preserve cli-bob on disk.
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/users/team%2Falice", strings.NewReader(`{"quota_bytes":12345}`))
	req.Header.Set("Authorization", "Bearer secret-admin-token")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	svc.AdminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH team%%2Falice status=%d body=%s", rec.Code, rec.Body.String())
	}

	onDisk, err := config.LoadNamedUsers(usersPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(onDisk) != 2 {
		t.Fatalf("expected external CLI user to be preserved on disk, got %d users: %+v", len(onDisk), onDisk)
	}

	// DELETE team/alice via %2F must also succeed.
	delReq := httptest.NewRequest(http.MethodDelete, "/api/v1/users/team%2Falice", nil)
	delReq.Header.Set("Authorization", "Bearer secret-admin-token")
	delRec := httptest.NewRecorder()
	svc.AdminHandler().ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE team%%2Falice status=%d body=%s", delRec.Code, delRec.Body.String())
	}
}
