package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelayCLIVersionAndArgs(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "protom-relay")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	out, err := exec.Command(bin, "-version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "protoM ") {
		t.Fatalf("-version = %q, %v", out, err)
	}
	if _, err := exec.Command(bin, "unexpected-arg").CombinedOutput(); err == nil {
		t.Fatal("relay accepted unexpected positional argument")
	}
}
