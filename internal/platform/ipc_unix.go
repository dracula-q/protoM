//go:build linux && !android

package platform

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// DefaultIPCEndpoint returns a user-private Unix domain socket path inside
// XDG_RUNTIME_DIR (or a 0700 per-UID fallback directory in /tmp).
func DefaultIPCEndpoint(name string) (string, error) {
	safe := sanitizeIPCName(name)
	if runtimeDir := os.Getenv("XDG_RUNTIME_DIR"); runtimeDir != "" {
		dir := filepath.Join(runtimeDir, "protom")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			return filepath.Join(dir, safe+".sock"), nil
		}
	}
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("protom-%d", os.Geteuid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, safe+".sock"), nil
}

type unixIPCListener struct {
	ln          *net.UnixListener
	path        string
	expectedUID uint32
}

func listenIPC(endpoint string) (ipcListener, error) {
	dir := filepath.Dir(endpoint)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// If a stale socket file exists, probe whether a live listener owns it.
	if fi, err := os.Lstat(endpoint); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("platform: IPC path %s exists and is not a socket", endpoint)
		}
		probe, derr := net.DialTimeout("unix", endpoint, 250*time.Millisecond)
		if derr == nil {
			_ = probe.Close()
			return nil, fmt.Errorf("platform: IPC socket %s is already in use", endpoint)
		}
		if rerr := os.Remove(endpoint); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return nil, rerr
		}
	}

	addr := &net.UnixAddr{Name: endpoint, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(endpoint, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return &unixIPCListener{
		ln:          ln,
		path:        endpoint,
		expectedUID: uint32(os.Geteuid()),
	}, nil
}

func (l *unixIPCListener) Addr() string { return l.path }

func (l *unixIPCListener) Close() error { return l.ln.Close() }

func (l *unixIPCListener) AcceptPeer() (ipcAccepted, error) {
	conn, err := l.ln.AcceptUnix()
	if err != nil {
		return ipcAccepted{}, err
	}
	cred, err := peerCredentials(conn)
	if err != nil {
		_ = conn.Close()
		return ipcAccepted{}, fmt.Errorf("%w: %v", ErrIPCUnauthorized, err)
	}
	if cred.Uid != l.expectedUID {
		_ = conn.Close()
		return ipcAccepted{}, fmt.Errorf("%w: peer uid %d does not match process uid %d", ErrIPCUnauthorized, cred.Uid, l.expectedUID)
	}
	return ipcAccepted{
		conn: conn,
		peer: IPCPeer{PID: int(cred.Pid), UID: int(cred.Uid)},
	}, nil
}

func dialIPC(ctx context.Context, endpoint string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", endpoint)
	if err != nil {
		return nil, err
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("platform: dial did not return a Unix domain connection")
	}
	cred, err := peerCredentials(uc)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %v", ErrIPCUnauthorized, err)
	}
	myUID := uint32(os.Geteuid())
	// Allow connecting to either our own user process or a root-owned helper.
	if cred.Uid != myUID && cred.Uid != 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: server uid %d does not match caller uid %d", ErrIPCUnauthorized, cred.Uid, myUID)
	}
	return uc, nil
}

func peerCredentials(conn *net.UnixConn) (*unix.Ucred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var sockErr error
	if cerr := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); cerr != nil {
		return nil, cerr
	}
	if sockErr != nil {
		return nil, sockErr
	}
	return cred, nil
}
