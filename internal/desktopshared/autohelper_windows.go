//go:build windows

package desktopshared

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"protom/internal/platform"
)

// EnsureTunHelper never elevates privileges. Use a configured service first.
// When already elevated (Administrator) in a registered production binary,
// re-exec the running executable as a detached `_tun-helper` child process so
// routes and Kill Switch survive client crashes.
func EnsureTunHelper(ctx context.Context, explicit string) (string, error) {
	if ep := strings.TrimSpace(explicit); ep != "" {
		return ep, nil
	}
	if ep, err := ResolveHelperEndpoint(""); err == nil && IsHelperAvailable(ep) {
		return ep, nil
	}
	if !canAutoSpawnHelper() {
		return "", errors.New("TUN auto-helper is disabled in this binary or test process")
	}
	if err := platform.CheckWindowsTunPrivileges(); err != nil {
		return "", err
	}
	ep, err := platform.DefaultHelperIPCEndpointForUID(0)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path for TUN helper: %w", err)
	}
	cmd := exec.Command(exe, AutoHelperCommand)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start TUN helper: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	timeout := time.NewTimer(4 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timeout.C:
			return "", errors.New("timeout starting TUN helper")
		case err := <-done:
			// A concurrent client may have won the race to bind the named pipe.
			if IsHelperAvailable(ep) {
				return ep, nil
			}
			return "", fmt.Errorf("TUN helper exited before becoming ready: %v", err)
		case <-tick.C:
			if IsHelperAvailable(ep) {
				return ep, nil
			}
		}
	}
}

// No route changes are permitted in the Windows client process, even if the
// helper goes away between discovery and tun.up.
func OpenStandaloneTun(platform.TunConfig) (platform.TunDevice, error) {
	return nil, errors.New("Windows TUN requires a running protoM helper")
}

func RunAutoHelper() error {
	if err := platform.CheckWindowsTunPrivileges(); err != nil {
		return err
	}
	ep, err := platform.DefaultHelperIPCEndpointForUID(0)
	if err != nil {
		return err
	}
	ksDir := platform.DefaultRootKillSwitchStateDir()
	if ksDir == "" {
		return errors.New("refusing to start elevated TUN helper without a protected Kill Switch state directory")
	}
	ks := platform.NewKillSwitch(ksDir)
	if adopted, rerr := ks.AdoptOrRecover(); rerr != nil {
		log.Printf("warn: adopt/recover Kill Switch state: %v", rerr)
	} else if adopted {
		log.Printf("info: adopted active Kill Switch protection from %s", ksDir)
	}
	if rerr := platform.RecoverPlatformTunBypassRoutes(); rerr != nil {
		log.Printf("warn: recover TUN bypass routes: %v", rerr)
	}
	h := NewTunHelper(platform.OpenTun, ks, log.Printf)
	defer h.Shutdown()
	srv, err := platform.NewIPCServer(ep, h.Handle)
	if err != nil {
		return err
	}
	defer srv.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- srv.Serve() }()
	// Keep the pipe available across restarts while the kill switch is active.
	// Stop an unused privileged process after an idle grace period.
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	idle := 0
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			return err
		case <-tick.C:
			h.mu.Lock()
			if h.dev != nil || h.closing != nil || h.retained != nil || h.killSwitch.Active() {
				idle = 0
			} else {
				idle++
			}
			h.closingServer = idle >= 10
			h.mu.Unlock()
			if idle >= 10 {
				return nil
			}
		}
	}
}
