package platform

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestValidateIPCOp(t *testing.T) {
	allowed := []string{
		IPCOpPing, IPCOpStatus, IPCOpStop,
		IPCOpTunUp, IPCOpTunDown, IPCOpTunStatus,
	}
	for _, op := range allowed {
		if err := ValidateIPCOp(op); err != nil {
			t.Errorf("ValidateIPCOp(%q) unexpected error: %v", op, err)
		}
	}
	forbidden := []string{"", "exec", "shell", "run", "profile.import", "set_key", "tun.exec"}
	for _, op := range forbidden {
		if err := ValidateIPCOp(op); !errors.Is(err, ErrIPCUnknownOp) {
			t.Errorf("ValidateIPCOp(%q) = %v, want ErrIPCUnknownOp", op, err)
		}
	}
}

func TestIPCServer_UnixEndToEndAndAuth(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Unix socket IPC test runs on Linux")
	}

	sockPath := filepath.Join(t.TempDir(), "control.sock")
	var lastPeer IPCPeer
	srv, err := NewIPCServer(sockPath, func(ctx context.Context, peer IPCPeer, req IPCRequest) (any, error) {
		lastPeer = peer
		switch req.Op {
		case IPCOpPing:
			return map[string]string{"pong": "ok"}, nil
		case IPCOpStatus:
			return map[string]any{"state": "running", "pid": peer.PID}, nil
		case IPCOpTunStatus:
			return map[string]any{"up": false}, nil
		default:
			return nil, errors.New("unhandled")
		}
	})
	if err != nil {
		t.Fatalf("NewIPCServer: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})

	// Verify 0600 permissions on the Unix domain socket.
	fi, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %o, want 0600", fi.Mode().Perm())
	}

	// Valid RPC calls.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := CallIPC(ctx, sockPath, IPCRequest{ID: "1", Op: IPCOpPing})
	if err != nil {
		t.Fatalf("CallIPC ping: %v", err)
	}
	if !resp.OK || resp.ID != "1" {
		t.Fatalf("unexpected ping resp: %+v", resp)
	}
	if lastPeer.UID != os.Geteuid() || lastPeer.PID != os.Getpid() {
		t.Fatalf("SO_PEERCRED mismatch: got uid=%d pid=%d, want uid=%d pid=%d", lastPeer.UID, lastPeer.PID, os.Geteuid(), os.Getpid())
	}

	resp, err = CallIPC(ctx, sockPath, IPCRequest{ID: "2", Op: IPCOpTunStatus})
	if err != nil || !resp.OK {
		t.Fatalf("CallIPC tun.status: resp=%+v err=%v", resp, err)
	}

	// Client-side rejection of forbidden op.
	if _, err := CallIPC(ctx, sockPath, IPCRequest{ID: "3", Op: "shell"}); !errors.Is(err, ErrIPCUnknownOp) {
		t.Fatalf("CallIPC forbidden op err = %v, want ErrIPCUnknownOp", err)
	}

	// Server-side rejection of forbidden op sent directly over raw socket.
	rawConn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	defer rawConn.Close()
	_, _ = rawConn.Write([]byte(`{"id":"bad","op":"exec","params":{"cmd":"id"}}` + "\n"))
	line, err := bufio.NewReader(rawConn).ReadString('\n')
	if err != nil {
		t.Fatalf("raw read: %v", err)
	}
	var badResp IPCResponse
	if err := json.Unmarshal([]byte(line), &badResp); err != nil {
		t.Fatalf("decode badResp: %v", err)
	}
	if badResp.OK || !strings.Contains(badResp.Error, "unknown or forbidden") {
		t.Fatalf("server failed to reject forbidden op: %+v", badResp)
	}

	// Clean shutdown unlinks the socket.
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	if _, err := os.Stat(sockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket still exists after Close: %v", err)
	}
}
