package mobile

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"protom/internal/config"
)

type memSecretBridge struct {
	mu         sync.Mutex
	persistent bool
	data       map[string][]byte
}

func newMemSecretBridge(persistent bool) *memSecretBridge {
	return &memSecretBridge{
		persistent: persistent,
		data:       make(map[string][]byte),
	}
}

func (m *memSecretBridge) Get(ref string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[ref]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, nil
}

func (m *memSecretBridge) Set(ref string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]byte, len(data))
	copy(cp, data)
	m.data[ref] = cp
	return nil
}

func (m *memSecretBridge) Delete(ref string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, ref)
	return nil
}

func (m *memSecretBridge) Persistent() bool { return m.persistent }

type stubPlatformBridge struct {
	protectFn func(fd int32) bool
	resolveFn func(host string) (string, error)

	protectCalls atomic.Int32
	resolveCalls atomic.Int32
}

func (b *stubPlatformBridge) ProtectFD(fd int32) bool {
	b.protectCalls.Add(1)
	if b.protectFn != nil {
		return b.protectFn(fd)
	}
	return true
}

func (b *stubPlatformBridge) ResolveHost(host string) (string, error) {
	b.resolveCalls.Add(1)
	if b.resolveFn != nil {
		return b.resolveFn(host)
	}
	return "", nil
}

type recordingListener struct {
	mu     sync.Mutex
	events []string
	ch     chan string
}

func newRecordingListener() *recordingListener {
	return &recordingListener{ch: make(chan string, 64)}
}

func (l *recordingListener) OnEvent(eventJSON string) {
	l.mu.Lock()
	l.events = append(l.events, eventJSON)
	l.mu.Unlock()
	select {
	case l.ch <- eventJSON:
	default:
	}
}

func (l *recordingListener) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := make([]string, len(l.events))
	copy(cp, l.events)
	return cp
}

func randomHex(t *testing.T, nBytes int) string {
	t.Helper()
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func makeTestLink(t *testing.T, serverAddr, name string) (link string, uid, psk, secret string) {
	t.Helper()
	uid = randomHex(t, 8)
	psk = randomHex(t, 32)
	secret = randomHex(t, 32)
	u := fmt.Sprintf("protom://%s:%s@%s?secret=%s&epoch=2026-01-01", uid, psk, serverAddr, secret)
	if name != "" {
		u += "#" + name
	}
	if _, err := config.ParseLink(u); err != nil {
		t.Fatalf("generated invalid test link: %v", err)
	}
	return u, uid, psk, secret
}

func isFDClosed(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return errors.Is(err, syscall.EBADF)
}

func makePipeFD(t *testing.T) (readFD int, writeFD int) {
	t.Helper()
	var fds [2]int
	if err := unix.Pipe2(fds[:], unix.O_CLOEXEC); err != nil {
		t.Fatalf("pipe2: %v", err)
	}
	return fds[0], fds[1]
}

func TestSingleOwnerFDCleanupOnErrorsAndStop(t *testing.T) {
	dir := t.TempDir()
	secrets := newMemSecretBridge(true)
	bridge := &stubPlatformBridge{}
	listener := newRecordingListener()

	ctrl, err := NewController(dir, secrets, bridge, listener)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Close()

	link, _, _, _ := makeTestLink(t, "127.0.0.1:4433", "ams-1")
	impRaw := ctrl.ImportProfile("Home", []byte(link))
	var imp importResult
	if err := json.Unmarshal([]byte(impRaw), &imp); err != nil || !imp.OK || imp.Profile == nil {
		t.Fatalf("ImportProfile failed: %s", impRaw)
	}

	// 1. Invalid MTU -> StartVPN must still adopt and close tunFD once.
	rfd, wfd := makePipeFD(t)
	defer unix.Close(wfd)
	if err := ctrl.StartVPN(imp.Profile.ID, int32(rfd), 100, "198.18.0.1/30", "198.18.0.2", "block"); err == nil {
		t.Fatal("expected error for invalid MTU")
	}
	if !isFDClosed(rfd) {
		t.Fatalf("tunFD %d leaked after invalid MTU error", rfd)
	}

	// 2. Nonexistent profile -> tunFD must be closed once.
	rfd2, wfd2 := makePipeFD(t)
	defer unix.Close(wfd2)
	if err := ctrl.StartVPN("does-not-exist", int32(rfd2), 1500, "198.18.0.1/30", "198.18.0.2", "block"); err == nil {
		t.Fatal("expected error for unknown profile")
	}
	if !isFDClosed(rfd2) {
		t.Fatalf("tunFD %d leaked after unknown profile error", rfd2)
	}

	// 3. Strict domain pin in TUN mode -> rejected with clear error and tunFD closed once.
	pinJSON := fmt.Sprintf(`{
		"socks5": "127.0.0.1:1080",
		"links": [%q],
		"balance": {"mode": "site", "pin": {"example.com": "ams-1"}}
	}`, link)
	impPinRaw := ctrl.ImportProfile("Pinned", []byte(pinJSON))
	var impPin importResult
	if err := json.Unmarshal([]byte(impPinRaw), &impPin); err != nil || !impPin.OK {
		t.Fatalf("ImportProfile(pinned) failed: %s", impPinRaw)
	}
	rfd3, wfd3 := makePipeFD(t)
	defer unix.Close(wfd3)
	err = ctrl.StartVPN(impPin.Profile.ID, int32(rfd3), 1500, "198.18.0.1/30", "198.18.0.2", "block")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "domain") {
		t.Fatalf("expected strict domain pin error, got: %v", err)
	}
	if !isFDClosed(rfd3) {
		t.Fatalf("tunFD %d leaked after domain pin rejection", rfd3)
	}

	// 4. Successful StartVPN -> Stop() closes tunFD exactly once; repeated Stop()
	// must NOT close a newly reused FD with the same numeric descriptor!
	rfd4, wfd4 := makePipeFD(t)
	defer unix.Close(wfd4)
	if err := ctrl.StartVPN(imp.Profile.ID, int32(rfd4), 1500, "198.18.0.1/30", "198.18.0.2", "block"); err != nil {
		t.Fatalf("StartVPN failed: %v", err)
	}
	if isFDClosed(rfd4) {
		t.Fatalf("tunFD %d closed prematurely while running", rfd4)
	}

	if err := ctrl.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if !isFDClosed(rfd4) {
		t.Fatalf("tunFD %d leaked after Stop()", rfd4)
	}

	// Allocate a new FD — on Unix, the OS typically reuses the lowest closed fd (rfd4).
	probeR, probeW := makePipeFD(t)
	defer unix.Close(probeR)
	defer unix.Close(probeW)

	// Calling Stop() repeatedly must be idempotent and MUST NOT double-close rfd4/probeR!
	for range 3 {
		if err := ctrl.Stop(); err != nil {
			t.Fatalf("repeated Stop() failed: %v", err)
		}
	}
	if isFDClosed(probeR) {
		t.Fatalf("double-close detected: newly allocated fd %d was closed by repeated Stop()", probeR)
	}
}

func TestProtectFDInvokedAndRejectsWhenFalse(t *testing.T) {
	// Spin up a local TCP listener so successful dial has a real target.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Case A: ProtectFD returns false -> TCP DialContext & UDP ListenUDP MUST fail.
	rejectBridge := &stubPlatformBridge{
		protectFn: func(fd int32) bool { return false },
		resolveFn: func(host string) (string, error) { return "127.0.0.1", nil },
	}
	hooksReject := buildSocketHooks(rejectBridge, newSocketTracker())

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if c, err := hooksReject.DialContext(ctx, "tcp", ln.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("expected DialContext to fail when ProtectFD returns false")
	} else if !errors.Is(err, errSocketProtectFailed) {
		t.Fatalf("expected errSocketProtectFailed, got: %v", err)
	}
	if rejectBridge.protectCalls.Load() < 1 {
		t.Fatal("expected ProtectFD to be called on TCP dial")
	}

	if uc, err := hooksReject.ListenUDP(ctx, "udp", ":0"); err == nil {
		_ = uc.Close()
		t.Fatal("expected ListenUDP to fail when ProtectFD returns false")
	} else if !errors.Is(err, errSocketProtectFailed) {
		t.Fatalf("expected errSocketProtectFailed for UDP, got: %v", err)
	}
	if rejectBridge.protectCalls.Load() < 2 {
		t.Fatal("expected ProtectFD to be called on UDP listen")
	}

	// Case B: ProtectFD returns true + ResolveHost maps custom hostname -> 127.0.0.1.
	allowBridge := &stubPlatformBridge{
		protectFn: func(fd int32) bool { return fd >= 0 },
		resolveFn: func(host string) (string, error) {
			if host == "node.protom.invalid" {
				return "::1, 127.0.0.1", nil
			}
			return "", nil
		},
	}
	tracker := newSocketTracker()
	hooksAllow := buildSocketHooks(allowBridge, tracker)

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	conn, err := hooksAllow.DialContext(ctx, "tcp", net.JoinHostPort("node.protom.invalid", port))
	if err != nil {
		t.Fatalf("DialContext with ResolveHost failed: %v", err)
	}
	defer conn.Close()
	if allowBridge.resolveCalls.Load() < 1 {
		t.Fatal("expected ResolveHost to be called for hostname dial")
	}

	ip, err := hooksAllow.ResolveIP(ctx, "node.protom.invalid")
	if err != nil || !ip.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("expected ResolveIP to prefer IPv4 127.0.0.1, got %v (err=%v)", ip, err)
	}

	uc, err := hooksAllow.ListenUDP(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer uc.Close()

	if closed := tracker.ResetAll(); closed < 2 {
		t.Fatalf("expected tracker.ResetAll to close both TCP and UDP sockets, closed %d", closed)
	}
}

func TestProfileLifecycleAndCanarySecretRedaction(t *testing.T) {
	dir := t.TempDir()
	// Also test explicit memory-only fallback when secrets == nil.
	memCtrl, err := NewController(dir, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewController(nil secrets): %v", err)
	}
	if !memCtrl.InMemoryOnly() || memCtrl.StorageMode() != "memory" {
		t.Fatalf("expected memory-only fallback, got inMem=%v mode=%s", memCtrl.InMemoryOnly(), memCtrl.StorageMode())
	}
	var memSnap mobileSnapshot
	if err := json.Unmarshal([]byte(memCtrl.SnapshotJSON()), &memSnap); err != nil {
		t.Fatalf("SnapshotJSON: %v", err)
	}
	if !memSnap.InMemoryOnly || memSnap.StorageMode != "memory" {
		t.Fatalf("SnapshotJSON missing memory-only flag: %+v", memSnap)
	}
	_ = memCtrl.Close()

	// Persistent secret bridge + event listener.
	secrets := newMemSecretBridge(true)
	listener := newRecordingListener()
	ctrl, err := NewController(dir, secrets, &stubPlatformBridge{}, listener)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Close()

	if ctrl.InMemoryOnly() || ctrl.StorageMode() != "keystore" {
		t.Fatalf("expected persistent keystore mode, got inMem=%v mode=%s", ctrl.InMemoryOnly(), ctrl.StorageMode())
	}

	canaryLink, canaryUID, canaryPSK, canarySecret := makeTestLink(t, "127.0.0.1:1", "canary-node")
	canaryPass := "CanarySocksPass_9948172635"

	assertNoCanary := func(where, text string) {
		t.Helper()
		for label, needle := range map[string]string{
			"link":   canaryLink,
			"uid":    canaryUID,
			"psk":    canaryPSK,
			"secret": canarySecret,
			"pass":   canaryPass,
		} {
			if strings.Contains(text, needle) {
				t.Fatalf("SECURITY LEAK: canary %s leaked in %s: %s", label, where, text)
			}
		}
	}

	// 1. Validate malformed JSON carrying canary secrets -> errors must NOT leak canaries.
	badJSON := fmt.Sprintf(`{"socks5":"127.0.0.1:1080","socks5_auth":{"username":"u","password":%q},"links":[%q],"unknown_extra":1}`, canaryPass, canaryLink)
	valBad := ctrl.ValidateProfile([]byte(badJSON))
	assertNoCanary("ValidateProfile(badJSON)", valBad)

	// 2. External listen address refused by default, allowed with explicit opt-in.
	extJSON := fmt.Sprintf(`{"socks5":"0.0.0.0:1080","socks5_auth":{"username":"u","password":%q},"links":[%q]}`, canaryPass, canaryLink)
	valExt := ctrl.ValidateProfile([]byte(extJSON))
	if !strings.Contains(valExt, "external_listen") {
		t.Fatalf("expected external_listen refusal, got: %s", valExt)
	}
	assertNoCanary("ValidateProfile(external)", valExt)

	impExtRefused := ctrl.ImportProfile("External", []byte(extJSON))
	if !strings.Contains(impExtRefused, "external_listen") {
		t.Fatalf("expected external_listen on ImportProfile, got: %s", impExtRefused)
	}
	assertNoCanary("ImportProfile(external refused)", impExtRefused)

	// 3. Valid import with auth + canary secrets.
	validJSON := fmt.Sprintf(`{"socks5":"127.0.0.1:1080","socks5_auth":{"username":"u","password":%q},"links":[%q]}`, canaryPass, canaryLink)
	valOK := ctrl.ValidateProfile([]byte(validJSON))
	assertNoCanary("ValidateProfile(valid)", valOK)
	if !strings.Contains(valOK, `"valid":true`) {
		t.Fatalf("expected valid=true, got: %s", valOK)
	}

	impOKRaw := ctrl.ImportProfile("Primary", []byte(validJSON))
	assertNoCanary("ImportProfile(valid)", impOKRaw)
	var impOK importResult
	if err := json.Unmarshal([]byte(impOKRaw), &impOK); err != nil || !impOK.OK || impOK.Profile == nil {
		t.Fatalf("ImportProfile failed: %s", impOKRaw)
	}

	// 4. ListProfiles, RenameProfile, SnapshotJSON must contain zero canaries.
	listed := ctrl.ListProfiles()
	assertNoCanary("ListProfiles", listed)
	if !strings.Contains(listed, impOK.Profile.ID) {
		t.Fatalf("profile missing from ListProfiles: %s", listed)
	}

	if err := ctrl.RenameProfile(impOK.Profile.ID, "Renamed Primary"); err != nil {
		t.Fatalf("RenameProfile: %v", err)
	}
	listed = ctrl.ListProfiles()
	assertNoCanary("ListProfiles(after rename)", listed)
	if !strings.Contains(listed, "Renamed Primary") {
		t.Fatalf("renamed profile missing: %s", listed)
	}

	// 5. Probe & Diagnose against closed port -> error & report must contain zero canaries.
	probeRes := ctrl.Probe(impOK.Profile.ID, 0)
	assertNoCanary("Probe", probeRes)

	diagRes := ctrl.Diagnose(impOK.Profile.ID, 0)
	assertNoCanary("Diagnose", diagRes)

	// 6. StartVPN + Stop + check SnapshotJSON & EventListener events for version==1 and zero canaries.
	rfd, wfd := makePipeFD(t)
	defer unix.Close(wfd)
	if err := ctrl.StartVPN(impOK.Profile.ID, int32(rfd), 1500, "198.18.0.1/30", "198.18.0.2", "block"); err != nil {
		t.Fatalf("StartVPN: %v", err)
	}
	snapJSON := ctrl.SnapshotJSON()
	assertNoCanary("SnapshotJSON", snapJSON)

	if err := ctrl.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	// Wait briefly for event goroutine to deliver running & idle events.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		evs := listener.all()
		if len(evs) >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	evs := listener.all()
	if len(evs) < 3 {
		t.Fatalf("expected at least 3 lifecycle events (starting, running, stopping/idle), got %d: %v", len(evs), evs)
	}
	for i, rawEv := range evs {
		assertNoCanary(fmt.Sprintf("Event[%d]", i), rawEv)
		var ev map[string]any
		if err := json.Unmarshal([]byte(rawEv), &ev); err != nil {
			t.Fatalf("invalid event JSON %q: %v", rawEv, err)
		}
		if v, ok := ev["version"].(float64); !ok || int(v) != 1 {
			t.Fatalf("event[%d] missing version=1: %s", i, rawEv)
		}
		for _, field := range []string{"session", "state", "server", "error"} {
			if _, ok := ev[field]; !ok {
				t.Fatalf("event[%d] missing required schema field %q: %s", i, field, rawEv)
			}
		}
	}

	// 7. DeleteProfile removes profile cleanly.
	if err := ctrl.DeleteProfile(impOK.Profile.ID); err != nil {
		t.Fatalf("DeleteProfile: %v", err)
	}
	if ctrl.ListProfiles() != "[]" {
		t.Fatalf("expected empty profile list after delete, got: %s", ctrl.ListProfiles())
	}
}

func TestNotifyNetworkChangedRateLimitAndNoDuplicateTunnel(t *testing.T) {
	dir := t.TempDir()
	ctrl, err := NewController(dir, newMemSecretBridge(true), &stubPlatformBridge{}, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	defer ctrl.Close()

	// Calling NotifyNetworkChanged while idle is a safe no-op.
	ctrl.NotifyNetworkChanged()
	if ctrl.netChangeCount != 0 {
		t.Fatalf("expected 0 network refreshes while idle, got %d", ctrl.netChangeCount)
	}

	link, _, _, _ := makeTestLink(t, "127.0.0.1:4433", "net-test")
	var imp importResult
	_ = json.Unmarshal([]byte(ctrl.ImportProfile("NetTest", []byte(link))), &imp)

	rfd, wfd := makePipeFD(t)
	defer unix.Close(wfd)
	if err := ctrl.StartVPN(imp.Profile.ID, int32(rfd), 1500, "198.18.0.1/30", "198.18.0.2", "block"); err != nil {
		t.Fatalf("StartVPN: %v", err)
	}

	var beforeSnap mobileSnapshot
	_ = json.Unmarshal([]byte(ctrl.SnapshotJSON()), &beforeSnap)

	// Attach a dummy tracked TCP conn to verify NotifyNetworkChanged closes it.
	c1, c2 := net.Pipe()
	defer c2.Close()
	ctrl.mu.Lock()
	ctrl.netMinInterval = 200 * time.Millisecond // speed up rate-limit test
	tracked := ctrl.activeTracker.trackTCP(c1)
	ctrl.mu.Unlock()
	defer tracked.Close()

	// Burst of 5 calls within <200ms should trigger exactly ONCE.
	for range 5 {
		ctrl.NotifyNetworkChanged()
	}
	ctrl.mu.Lock()
	count1 := ctrl.netChangeCount
	ctrl.mu.Unlock()
	if count1 != 1 {
		t.Fatalf("expected burst to be rate-limited to 1 refresh, got %d", count1)
	}
	// Verify tracked socket was closed by the refresh.
	if _, err := c2.Write([]byte("ping")); err == nil {
		t.Fatal("expected tracked socket to be closed by NotifyNetworkChanged")
	}

	// Verify same session ID is still running (no duplicate tunnel spawned).
	var afterSnap mobileSnapshot
	_ = json.Unmarshal([]byte(ctrl.SnapshotJSON()), &afterSnap)
	if afterSnap.SessionID != beforeSnap.SessionID || afterSnap.State != "running" {
		t.Fatalf("NotifyNetworkChanged mutated session unexpectedly: before=%+v after=%+v", beforeSnap, afterSnap)
	}

	// After interval elapses, next NotifyNetworkChanged is accepted.
	time.Sleep(220 * time.Millisecond)
	ctrl.NotifyNetworkChanged()
	ctrl.mu.Lock()
	count2 := ctrl.netChangeCount
	ctrl.mu.Unlock()
	if count2 != 2 {
		t.Fatalf("expected second refresh after rate-limit interval, got %d", count2)
	}

	if err := ctrl.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}
