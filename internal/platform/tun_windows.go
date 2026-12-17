//go:build windows

package platform

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wintunRingCapacity = 0x400000 // 4 MiB Wintun ring buffer
	wintunCmdTimeout   = 15 * time.Second
)

// CheckWindowsTunPrivileges verifies Administrator elevation BEFORE loading
// Wintun or modifying OS routes/DNS.
func CheckWindowsTunPrivileges() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return fmt.Errorf("%w: Administrator privileges (or privileged TUN helper) are required on Windows", ErrTunPermission)
	}
	return nil
}

// ValidateWintunDLL verifies that wintun.dll exists inside the trusted absolute
// directory dir, matches the current CPU architecture PE header, and (when
// expectedSHA256 is non-empty) matches the expected SHA-256 digest.
func ValidateWintunDLL(dir, expectedSHA256 string) (string, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" || !filepath.IsAbs(dir) {
		return "", fmt.Errorf("%w: wintun DLL directory must be a non-empty absolute trusted path", ErrWintunInvalid)
	}
	fullPath := filepath.Join(filepath.Clean(dir), "wintun.dll")
	fi, err := os.Lstat(fullPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s", ErrWintunMissing, fullPath)
		}
		return "", fmt.Errorf("%w: stat %s: %v", ErrWintunInvalid, fullPath, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %s is not a regular file", ErrWintunInvalid, fullPath)
	}
	if err := verifyPEArchitecture(fullPath, runtime.GOARCH); err != nil {
		return "", err
	}
	if want := strings.TrimSpace(expectedSHA256); want != "" {
		wantBytes, err := hex.DecodeString(want)
		if err != nil || len(wantBytes) != sha256.Size {
			return "", fmt.Errorf("%w: invalid expected SHA-256 hex digest", ErrWintunInvalid)
		}
		got, err := fileSHA256(fullPath)
		if err != nil {
			return "", fmt.Errorf("%w: hash %s: %v", ErrWintunInvalid, fullPath, err)
		}
		if subtle.ConstantTimeCompare(got[:], wantBytes) != 1 {
			return "", fmt.Errorf("%w: SHA-256 mismatch for %s", ErrWintunInvalid, fullPath)
		}
	}
	return fullPath, nil
}

func verifyPEArchitecture(path, goarch string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%w: open %s: %v", ErrWintunInvalid, path, err)
	}
	defer f.Close()

	var dos [64]byte
	if _, err := io.ReadFull(f, dos[:]); err != nil {
		return fmt.Errorf("%w: truncated DOS header in %s", ErrWintunInvalid, path)
	}
	if dos[0] != 'M' || dos[1] != 'Z' {
		return fmt.Errorf("%w: %s is not a valid PE DLL", ErrWintunInvalid, path)
	}
	peOffset := int64(binary.LittleEndian.Uint32(dos[60:64]))
	var peHdr [6]byte
	if _, err := f.ReadAt(peHdr[:], peOffset); err != nil {
		return fmt.Errorf("%w: unreadable PE header in %s", ErrWintunInvalid, path)
	}
	if peHdr[0] != 'P' || peHdr[1] != 'E' || peHdr[2] != 0 || peHdr[3] != 0 {
		return fmt.Errorf("%w: invalid PE signature in %s", ErrWintunInvalid, path)
	}
	machine := binary.LittleEndian.Uint16(peHdr[4:6])
	var want uint16
	switch goarch {
	case "amd64":
		want = 0x8664
	case "arm64":
		want = 0xAA64
	case "386":
		want = 0x014C
	default:
		return fmt.Errorf("%w: unsupported Windows architecture %q", ErrUnsupported, goarch)
	}
	if machine != want {
		return fmt.Errorf("%w: %s machine 0x%04x does not match %s (0x%04x)", ErrWintunInvalid, path, machine, goarch, want)
	}
	return nil
}

func fileSHA256(path string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

type wintunAPI struct {
	dll                *windows.LazyDLL
	createAdapter      *windows.LazyProc
	closeAdapter       *windows.LazyProc
	startSession       *windows.LazyProc
	endSession         *windows.LazyProc
	getReadWaitEvent   *windows.LazyProc
	receivePacket      *windows.LazyProc
	releaseRecvPacket  *windows.LazyProc
	allocateSendPacket *windows.LazyProc
	sendPacket         *windows.LazyProc
}

func loadWintun(fullPath string) (*wintunAPI, error) {
	// windows.NewLazyDLL with an absolute path loads strictly from fullPath.
	dll := windows.NewLazyDLL(fullPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("%w: load %s: %v", ErrWintunInvalid, fullPath, err)
	}
	api := &wintunAPI{
		dll:                dll,
		createAdapter:      dll.NewProc("WintunCreateAdapter"),
		closeAdapter:       dll.NewProc("WintunCloseAdapter"),
		startSession:       dll.NewProc("WintunStartSession"),
		endSession:         dll.NewProc("WintunEndSession"),
		getReadWaitEvent:   dll.NewProc("WintunGetReadWaitEvent"),
		receivePacket:      dll.NewProc("WintunReceivePacket"),
		releaseRecvPacket:  dll.NewProc("WintunReleaseReceivePacket"),
		allocateSendPacket: dll.NewProc("WintunAllocateSendPacket"),
		sendPacket:         dll.NewProc("WintunSendPacket"),
	}
	for _, p := range []*windows.LazyProc{
		api.createAdapter, api.closeAdapter, api.startSession, api.endSession,
		api.getReadWaitEvent, api.receivePacket, api.releaseRecvPacket,
		api.allocateSendPacket, api.sendPacket,
	} {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("%w: missing export %s: %v", ErrWintunInvalid, p.Name, err)
		}
	}
	return api, nil
}

type wintunDevice struct {
	api        *wintunAPI
	adapter    uintptr
	session    uintptr
	readEvent  windows.Handle
	closeEvent windows.Handle
	name       string
	mtu        int
	onClose    func() error

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func openPlatformTun(cfg TunConfig) (TunDevice, error) {
	if err := CheckWindowsTunPrivileges(); err != nil {
		return nil, err
	}
	dllPath, err := ValidateWintunDLL(cfg.WintunDLLDir, cfg.WintunSHA256)
	if err != nil {
		return nil, err
	}
	api, err := loadWintun(dllPath)
	if err != nil {
		return nil, err
	}

	namePtr, err := windows.UTF16PtrFromString(cfg.Name)
	if err != nil {
		return nil, err
	}
	typePtr, err := windows.UTF16PtrFromString("protoM")
	if err != nil {
		return nil, err
	}
	adapter, _, callErr := api.createAdapter.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(typePtr)),
		0,
	)
	if adapter == 0 {
		return nil, fmt.Errorf("platform: WintunCreateAdapter %q: %w", cfg.Name, callErr)
	}

	session, _, callErr := api.startSession.Call(adapter, wintunRingCapacity)
	if session == 0 {
		_, _, _ = api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("platform: WintunStartSession %q: %w", cfg.Name, callErr)
	}

	readEvRaw, _, _ := api.getReadWaitEvent.Call(session)
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_, _, _ = api.endSession.Call(session)
		_, _, _ = api.closeAdapter.Call(adapter)
		return nil, err
	}

	var rollbacks []func() error
	addRollback := func(fn func() error) { rollbacks = append(rollbacks, fn) }
	runRollbacks := func() error {
		var errs []error
		for i := len(rollbacks) - 1; i >= 0; i-- {
			if rerr := rollbacks[i](); rerr != nil {
				errs = append(errs, rerr)
			}
		}
		return errors.Join(errs...)
	}
	fail := func(err error) (TunDevice, error) {
		_ = runRollbacks()
		_ = windows.CloseHandle(closeEv)
		_, _, _ = api.endSession.Call(session)
		_, _, _ = api.closeAdapter.Call(adapter)
		return nil, err
	}

	// Configure IPv4 address, MTU, DNS, and routes with rollback.
	p4 := netip.MustParsePrefix(strings.TrimSpace(cfg.IPv4CIDR))
	mask := ipv4PrefixMaskString(p4.Bits())
	if err := runWinNetCmd("netsh", "interface", "ipv4", "set", "address", "name="+cfg.Name, "source=static", "address="+p4.Addr().String(), "mask="+mask); err != nil {
		return fail(fmt.Errorf("platform: set Wintun IPv4 address: %w", err))
	}
	if err := runWinNetCmd("netsh", "interface", "ipv4", "set", "subinterface", cfg.Name, "mtu="+strconv.Itoa(cfg.MTU), "store=active"); err != nil {
		return fail(fmt.Errorf("platform: set Wintun MTU: %w", err))
	}
	if len(cfg.DNSServers) > 0 {
		if err := runWinNetCmd("netsh", "interface", "ipv4", "set", "dnsservers", "name="+cfg.Name, "source=static", "address="+cfg.DNSServers[0], "register=none", "validate=no"); err != nil {
			return fail(fmt.Errorf("platform: set Wintun DNS: %w", err))
		}
		for i := 1; i < len(cfg.DNSServers); i++ {
			_ = runWinNetCmd("netsh", "interface", "ipv4", "add", "dnsservers", "name="+cfg.Name, "address="+cfg.DNSServers[i], "index="+strconv.Itoa(i+1), "validate=no")
		}
		addRollback(func() error {
			return runWinNetCmd("netsh", "interface", "ipv4", "set", "dnsservers", "name="+cfg.Name, "source=dhcp")
		})
	}
	if cfg.RouteDefault {
		gw, err := queryWindowsDefaultGateway()
		if err == nil && gw != "" {
			seen := make(map[netip.Addr]bool, len(cfg.BypassIPs))
			for _, ip := range cfg.BypassIPs {
				ip = ip.Unmap()
				if !ip.Is4() || ip.IsLoopback() || seen[ip] {
					continue
				}
				seen[ip] = true
				target := ip.String()
				if err := runWinNetCmd("route", "add", target, "mask", "255.255.255.255", gw, "metric", "1"); err != nil {
					return fail(fmt.Errorf("platform: install Windows bypass route for %s: %w", target, err))
				}
				ipCopy := target
				addRollback(func() error {
					return runWinNetCmd("route", "delete", ipCopy, "mask", "255.255.255.255", gw)
				})
			}
		}
		for _, split := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			if err := runWinNetCmd("netsh", "interface", "ipv4", "add", "route", split, cfg.Name, "metric=1", "store=active"); err != nil {
				return fail(fmt.Errorf("platform: install Windows TUN route %s: %w", split, err))
			}
			rCopy := split
			addRollback(func() error {
				return runWinNetCmd("netsh", "interface", "ipv4", "delete", "route", rCopy, cfg.Name, "store=active")
			})
		}
	}

	return &wintunDevice{
		api:        api,
		adapter:    adapter,
		session:    session,
		readEvent:  windows.Handle(readEvRaw),
		closeEvent: closeEv,
		name:       cfg.Name,
		mtu:        cfg.MTU,
		onClose:    runRollbacks,
	}, nil
}

func (d *wintunDevice) ReadPacket(buf []byte) (int, error) {
	for {
		if d.closed.Load() {
			return 0, os.ErrClosed
		}
		var pktSize uint32
		pktPtr, _, callErr := d.api.receivePacket.Call(d.session, uintptr(unsafe.Pointer(&pktSize)))
		if pktPtr != 0 {
			src := unsafe.Slice((*byte)(unsafe.Pointer(pktPtr)), int(pktSize))
			n := copy(buf, src)
			_, _, _ = d.api.releaseRecvPacket.Call(d.session, pktPtr)
			return n, nil
		}
		if !errors.Is(callErr, windows.ERROR_NO_MORE_ITEMS) {
			if d.closed.Load() {
				return 0, os.ErrClosed
			}
			return 0, callErr
		}
		handles := []windows.Handle{d.readEvent, d.closeEvent}
		res, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
		if err != nil {
			return 0, err
		}
		if res == windows.WAIT_OBJECT_0+1 {
			return 0, os.ErrClosed
		}
	}
}

func (d *wintunDevice) WritePacket(pkt []byte) (int, error) {
	if d.closed.Load() {
		return 0, os.ErrClosed
	}
	if len(pkt) == 0 {
		return 0, nil
	}
	dstPtr, _, callErr := d.api.allocateSendPacket.Call(d.session, uintptr(uint32(len(pkt))))
	if dstPtr == 0 {
		return 0, callErr
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(dstPtr)), len(pkt))
	copy(dst, pkt)
	_, _, _ = d.api.sendPacket.Call(d.session, dstPtr)
	return len(pkt), nil
}

func (d *wintunDevice) MTU() int     { return d.mtu }
func (d *wintunDevice) Name() string { return d.name }

func (d *wintunDevice) Close() error {
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		_ = windows.SetEvent(d.closeEvent)
		var errs []error
		if d.onClose != nil {
			if err := d.onClose(); err != nil {
				errs = append(errs, err)
			}
		}
		_, _, _ = d.api.endSession.Call(d.session)
		_, _, _ = d.api.closeAdapter.Call(d.adapter)
		_ = windows.CloseHandle(d.closeEvent)
		d.closeErr = errors.Join(errs...)
	})
	return d.closeErr
}

func ipv4PrefixMaskString(bits int) string {
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}

func queryWindowsDefaultGateway() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wintunCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "route", "print", "0.0.0.0").CombinedOutput()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 4 && fields[0] == "0.0.0.0" && fields[1] == "0.0.0.0" {
			if addr, aerr := netip.ParseAddr(fields[2]); aerr == nil && addr.Is4() {
				return addr.String(), nil
			}
		}
	}
	return "", errors.New("no default IPv4 gateway found")
}

func runWinNetCmd(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), wintunCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
		}
		return fmt.Errorf("%s %s: %s (%w)", name, strings.Join(args, " "), msg, err)
	}
	return nil
}
