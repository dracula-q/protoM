//go:build linux && !android

package platform

import (
	"os"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxHelpers(t *testing.T) {
	// CAP_NET_ADMIN is bit 12 -> 0x1000.
	if !parseCapEffHasBit("Name:\ttest\nCapEff:\t0000000000001000\n", 12) {
		t.Fatal("expected CAP_NET_ADMIN bit 12 to be detected")
	}
	if parseCapEffHasBit("Name:\ttest\nCapEff:\t0000000000000000\n", 12) {
		t.Fatal("unexpected CAP_NET_ADMIN bit on zero CapEff")
	}

	r, err := parseLinuxDefaultRoute("default via 192.168.1.1 dev eth0 proto dhcp metric 100\n")
	if err != nil {
		t.Fatalf("parseLinuxDefaultRoute: %v", err)
	}
	if r.Gateway != "192.168.1.1" || r.Dev != "eth0" {
		t.Fatalf("parsed route = %+v, want via 192.168.1.1 dev eth0", r)
	}
}

func TestFDTunDevice_SingleOwnerCloseOnce(t *testing.T) {
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatalf("unix.Pipe: %v", err)
	}
	wFile := os.NewFile(uintptr(fds[1]), "pipe-w")
	defer wFile.Close()

	closeCount := 0
	var mu sync.Mutex
	dev, err := newFDTunDevice(fds[0], "test-fd-tun", 1400, func() error {
		mu.Lock()
		closeCount++
		mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatalf("newFDTunDevice: %v", err)
	}

	if _, err := wFile.Write([]byte("hello-packet")); err != nil {
		t.Fatalf("write pipe: %v", err)
	}
	buf := make([]byte, 64)
	n, err := dev.ReadPacket(buf)
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if string(buf[:n]) != "hello-packet" {
		t.Fatalf("got %q, want %q", string(buf[:n]), "hello-packet")
	}

	// Concurrent Close calls must invoke cleanup/close exactly once.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = dev.Close()
		}()
	}
	wg.Wait()

	mu.Lock()
	gotCloseCount := closeCount
	mu.Unlock()
	if gotCloseCount != 1 {
		t.Fatalf("onClose called %d times, want 1", gotCloseCount)
	}
	if _, err := dev.ReadPacket(buf); err == nil {
		t.Fatal("ReadPacket after Close must fail")
	}
}
