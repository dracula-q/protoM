package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServiceUnitRejectsNewlineInjectionAndEscapesSpecifiers(t *testing.T) {
	dir := t.TempDir()
	evilDir := filepath.Join(dir, "a\nExecStartPre=/bin/sh")
	if err := os.MkdirAll(evilDir, 0o755); err != nil {
		t.Skipf("OS rejected newline in path: %v", err)
	}
	cfgPath := filepath.Join(evilDir, "server.json")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := serviceUnit(cfgPath); err == nil {
		t.Fatal("expected serviceUnit to reject config path containing newline")
	}

	unit := unitText("/opt/100%$bin/protom-server", "/opt/100%$dir/server.json", "protom")
	if !strings.Contains(unit, "WorkingDirectory=/opt/100%%$dir\n") {
		t.Fatalf("expected %% escaped and unquoted WorkingDirectory:\n%s", unit)
	}
	if !strings.Contains(unit, "ExecStart=/opt/100%%$$bin/protom-server -config /opt/100%%$$dir/server.json\n") {
		t.Fatalf("expected %% and $ escaped in ExecStart:\n%s", unit)
	}
}
