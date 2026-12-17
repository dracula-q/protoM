package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"protom/core"
	"protom/internal/config"
	"protom/internal/handshake"
	"protom/internal/platform"
	"protom/internal/profiles"
	"protom/internal/transport"
)

type testPersistentSecretBackend struct {
	mu   sync.Mutex
	keys map[string][]byte
}

func newTestPersistentSecretBackend() *testPersistentSecretBackend {
	return &testPersistentSecretBackend{keys: make(map[string][]byte)}
}

func (b *testPersistentSecretBackend) Name() string     { return "test-persistent" }
func (b *testPersistentSecretBackend) Persistent() bool { return true }

func (b *testPersistentSecretBackend) Get(ref string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, ok := b.keys[ref]
	if !ok {
		return nil, profiles.ErrSecretNotFound
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, nil
}

func (b *testPersistentSecretBackend) Set(ref string, secret []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make([]byte, len(secret))
	copy(cp, secret)
	b.keys[ref] = cp
	return nil
}

func (b *testPersistentSecretBackend) Delete(ref string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.keys, ref)
	return nil
}

type unavailableSecretBackend struct{}

func (unavailableSecretBackend) Name() string     { return "unavailable" }
func (unavailableSecretBackend) Persistent() bool { return true }
func (unavailableSecretBackend) Get(string) ([]byte, error) {
	return nil, profiles.ErrSecretStoreUnavailable
}
func (unavailableSecretBackend) Set(string, []byte) error {
	return profiles.ErrSecretStoreUnavailable
}
func (unavailableSecretBackend) Delete(string) error {
	return profiles.ErrSecretStoreUnavailable
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type cliResult struct {
	code   int
	stdout string
	stderr string
}

func execCLI(ctx context.Context, secret profiles.SecretBackend, stdin string, args ...string) cliResult {
	var outBuf, errBuf syncBuffer
	r := &appRunner{
		stdin:         strings.NewReader(stdin),
		stdout:        &outBuf,
		stderr:        &errBuf,
		secretBackend: secret,
	}
	code := r.run(ctx, args)
	return cliResult{
		code:   code,
		stdout: outBuf.String(),
		stderr: errBuf.String(),
	}
}

func currentEpoch() string {
	return time.Now().UTC().Format("2006-01")
}

func makeCanaryCredentials() (uidHex, pskHex, secHex, authPass string, user handshake.User, sec [32]byte) {
	uidHex = "a1b2c3d4e5f60718"
	pskHex = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	secHex = "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211"
	authPass = "CANARY_DESKTOP_PROXY_PASS_8842"

	ub, _ := hex.DecodeString(uidHex)
	pb, _ := hex.DecodeString(pskHex)
	sb, _ := hex.DecodeString(secHex)
	copy(user.ID[:], ub)
	copy(user.PSK[:], pb)
	copy(sec[:], sb)
	return
}

func assertNoCanaries(t *testing.T, label, text string, canaries ...string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, c := range canaries {
		if c == "" {
			continue
		}
		if strings.Contains(lower, strings.ToLower(c)) {
			t.Fatalf("%s leaked canary %q in output:\n%s", label, c, text)
		}
	}
	if strings.Contains(lower, "protom://") && !strings.Contains(lower, "protom://[redacted]") {
		t.Fatalf("%s leaked unredacted protom:// link in output:\n%s", label, text)
	}
}

func TestVersionCommand(t *testing.T) {
	res := execCLI(context.Background(), nil, "", "version")
	if res.code != 0 {
		t.Fatalf("version exit = %d, stderr=%s", res.code, res.stderr)
	}
	want := "protoM " + transport.Version
	if strings.TrimSpace(res.stdout) != want {
		t.Fatalf("version stdout = %q, want %q", strings.TrimSpace(res.stdout), want)
	}
}

func TestImportRejectsSecretArgsAndEnforcesSecretStore(t *testing.T) {
	uidHex, pskHex, secHex, authPass, user, sec := makeCanaryCredentials()
	link := config.Link{
		Name:          "ams-1",
		Server:        "198.51.100.10:443",
		Epoch:         currentEpoch(),
		UserID:        user.ID,
		PSK:           user.PSK,
		DialectSecret: sec,
	}
	rawLink := link.String()
	rawJSON := fmt.Sprintf(`{"socks5":"127.0.0.1:1080","socks5_auth":{"username":"u","password":%q},"links":[%q]}`, authPass, rawLink)
	canaries := []string{uidHex, pskHex, secHex, authPass, rawLink}

	stateDir := t.TempDir()
	secStore := newTestPersistentSecretBackend()

	// 1. Raw link in positional argument must be rejected without echoing it.
	r1 := execCLI(context.Background(), secStore, "", "import", "--state-dir", stateDir, rawLink)
	if r1.code == 0 {
		t.Fatalf("expected import with positional protom:// link to fail")
	}
	assertNoCanaries(t, "import positional link", r1.stdout+r1.stderr, canaries...)

	// 2. Raw JSON config in positional argument or --file must be rejected without echoing.
	r2 := execCLI(context.Background(), secStore, "", "import", rawJSON)
	if r2.code == 0 {
		t.Fatalf("expected import with positional JSON to fail")
	}
	assertNoCanaries(t, "import positional JSON", r2.stdout+r2.stderr, canaries...)

	r3 := execCLI(context.Background(), secStore, "", "import", "--file", rawLink)
	if r3.code == 0 {
		t.Fatalf("expected import --file <protom://> to fail")
	}
	assertNoCanaries(t, "import --file link", r3.stdout+r3.stderr, canaries...)

	// 4. Even benign unexpected positional arg on import must be rejected.
	r4 := execCLI(context.Background(), secStore, rawLink, "import", "--state-dir", stateDir, "extra-arg")
	if r4.code == 0 {
		t.Fatalf("expected import with extra positional arg to fail")
	}

	// 5. When OS secret backend fails (simulated via nil backend if secret-tool absent,
	// or failing Set backend) and --memory-only is NOT passed, import must fail and not
	// leave plaintext files on disk.
	emptyDir := filepath.Join(t.TempDir(), "no-secret-store")
	var failOut, failErr syncBuffer
	failRunner := &appRunner{
		stdin:         strings.NewReader(rawLink),
		stdout:        &failOut,
		stderr:        &failErr,
		secretBackend: unavailableSecretBackend{},
	}
	if code := failRunner.run(context.Background(), []string{"import", "--state-dir", emptyDir}); code == 0 {
		t.Fatalf("expected import to fail when secret backend fails without --memory-only")
	}
	assertNoCanaries(t, "import failed store", failOut.String()+failErr.String(), canaries...)

	// 6. Explicit --memory-only import from stdin succeeds with zero secrets printed.
	memRes := execCLI(context.Background(), nil, rawLink+"\n", "import", "--name", "MemProfile", "--memory-only")
	if memRes.code != 0 {
		t.Fatalf("import --memory-only failed (%d): %s", memRes.code, memRes.stderr)
	}
	assertNoCanaries(t, "import --memory-only", memRes.stdout+memRes.stderr, canaries...)
	var impOut importResultJSON
	if err := json.Unmarshal([]byte(memRes.stdout), &impOut); err != nil {
		t.Fatalf("decode import JSON: %v", err)
	}
	if impOut.ID == "" || impOut.Name != "MemProfile" || !impOut.MemoryOnly || impOut.ServerCount != 1 {
		t.Fatalf("unexpected import result: %+v", impOut)
	}
}

func TestValidateAndProfilesLifecycle(t *testing.T) {
	uidHex, pskHex, secHex, authPass, user, sec := makeCanaryCredentials()
	l1 := config.Link{
		Name:          "nl-ams-1",
		Server:        "198.51.100.1:443",
		Epoch:         currentEpoch(),
		UserID:        user.ID,
		PSK:           user.PSK,
		DialectSecret: sec,
	}
	l2 := config.Link{
		Name:          "de-fra-2",
		Server:        "203.0.113.2:443",
		Epoch:         currentEpoch(),
		UserID:        user.ID,
		PSK:           user.PSK,
		DialectSecret: sec,
	}
	canaries := []string{uidHex, pskHex, secHex, authPass, l1.String(), l2.String()}

	// 1. Validate multi-line links from stdin.
	multiLinks := l1.String() + "\n" + l2.String() + "\n"
	vOK := execCLI(context.Background(), nil, multiLinks, "validate")
	if vOK.code != 0 {
		t.Fatalf("validate valid links exit=%d stderr=%s stdout=%s", vOK.code, vOK.stderr, vOK.stdout)
	}
	assertNoCanaries(t, "validate ok", vOK.stdout+vOK.stderr, canaries...)
	var vr core.ValidationResult
	if err := json.Unmarshal([]byte(vOK.stdout), &vr); err != nil {
		t.Fatalf("unmarshal validate result: %v", err)
	}
	if !vr.Valid || vr.Summary.ServerCount != 2 || vr.Summary.SOCKS5 != "127.0.0.1:1080" {
		t.Fatalf("unexpected validation summary: %+v", vr)
	}

	// 2. Validate invalid JSON (unknown field + canary secret) -> exit 1, redacted!
	badJSON := fmt.Sprintf(`{"socks5":"127.0.0.1:1080","unknown_secret":%q,"links":[%q]}`, pskHex, l1.String())
	vBad := execCLI(context.Background(), nil, badJSON, "validate")
	if vBad.code != 1 {
		t.Fatalf("validate bad JSON exit=%d, want 1", vBad.code)
	}
	assertNoCanaries(t, "validate invalid JSON", vBad.stdout+vBad.stderr, canaries...)
	var vrBad core.ValidationResult
	if err := json.Unmarshal([]byte(vBad.stdout), &vrBad); err != nil {
		t.Fatalf("unmarshal bad validate result: %v", err)
	}
	if vrBad.Valid || vrBad.Code != string(profiles.CodeUnknownField) {
		t.Fatalf("expected invalid unknown_field result, got %+v", vrBad)
	}

	// 3. Validate external listen blocked by default, permitted with --allow-external.
	extJSON := fmt.Sprintf(`{"socks5":"0.0.0.0:1080","socks5_auth":{"username":"u","password":%q},"links":[%q]}`, authPass, l1.String())
	vExtBlocked := execCLI(context.Background(), nil, extJSON, "validate")
	if vExtBlocked.code != 1 {
		t.Fatalf("expected non-loopback validate without --allow-external to exit 1")
	}
	vExtAllowed := execCLI(context.Background(), nil, extJSON, "validate", "--allow-external")
	if vExtAllowed.code != 0 {
		t.Fatalf("expected non-loopback validate with --allow-external to exit 0: %s", vExtAllowed.stdout)
	}
	assertNoCanaries(t, "validate external", vExtBlocked.stdout+vExtAllowed.stdout, canaries...)

	// 4. Import two profiles and exercise profiles list / show / delete.
	stateDir := t.TempDir()
	secStore := newTestPersistentSecretBackend()

	imp1 := execCLI(context.Background(), secStore, multiLinks, "import", "--name", "Europe", "--state-dir", stateDir)
	if imp1.code != 0 {
		t.Fatalf("import 1 failed: %s", imp1.stderr)
	}
	var p1 importResultJSON
	if err := json.Unmarshal([]byte(imp1.stdout), &p1); err != nil {
		t.Fatal(err)
	}

	file2 := filepath.Join(t.TempDir(), "profile2.txt")
	if err := os.WriteFile(file2, []byte(l1.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	imp2 := execCLI(context.Background(), secStore, "", "import", "--name", "Single", "--file", file2, "--state-dir", stateDir)
	if imp2.code != 0 {
		t.Fatalf("import 2 failed: %s", imp2.stderr)
	}
	var p2 importResultJSON
	if err := json.Unmarshal([]byte(imp2.stdout), &p2); err != nil {
		t.Fatal(err)
	}

	// Verify profiles.json on disk contains zero secrets.
	diskIndex, err := os.ReadFile(filepath.Join(stateDir, "profiles.json"))
	if err != nil {
		t.Fatal(err)
	}
	assertNoCanaries(t, "on-disk profiles.json", string(diskIndex), canaries...)

	listRes := execCLI(context.Background(), secStore, "", "profiles", "list", "--state-dir", stateDir)
	if listRes.code != 0 {
		t.Fatalf("profiles list failed: %s", listRes.stderr)
	}
	assertNoCanaries(t, "profiles list", listRes.stdout, canaries...)
	var listed []profileMetadataView
	if err := json.Unmarshal([]byte(listRes.stdout), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 {
		t.Fatalf("len(listed) = %d, want 2", len(listed))
	}

	showRes := execCLI(context.Background(), secStore, "", "profiles", "show", "--id", p1.ID, "--state-dir", stateDir)
	if showRes.code != 0 {
		t.Fatalf("profiles show failed: %s", showRes.stderr)
	}
	assertNoCanaries(t, "profiles show", showRes.stdout, canaries...)
	var shown profileMetadataView
	if err := json.Unmarshal([]byte(showRes.stdout), &shown); err != nil {
		t.Fatal(err)
	}
	if shown.ID != p1.ID || shown.Name != "Europe" || shown.ServerCount != 2 {
		t.Fatalf("unexpected shown metadata: %+v", shown)
	}

	delRes := execCLI(context.Background(), secStore, "", "profiles", "delete", "--id", p1.ID, "--state-dir", stateDir)
	if delRes.code != 0 {
		t.Fatalf("profiles delete failed: %s", delRes.stderr)
	}

	showDeleted := execCLI(context.Background(), secStore, "", "profiles", "show", "--id", p1.ID, "--state-dir", stateDir)
	if showDeleted.code == 0 {
		t.Fatalf("expected show on deleted profile to fail")
	}

	listAfter := execCLI(context.Background(), secStore, "", "profiles", "--state-dir", stateDir, "list")
	if listAfter.code != 0 {
		t.Fatalf("profiles list after delete failed: %s", listAfter.stderr)
	}
	var remaining []profileMetadataView
	if err := json.Unmarshal([]byte(listAfter.stdout), &remaining); err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0].ID != p2.ID {
		t.Fatalf("remaining profiles = %+v, want only %s", remaining, p2.ID)
	}
}

func TestForegroundStartIPCStatusRealSOCKS5HTTPTrafficProbeDiagnoseAndStop(t *testing.T) {
	uidHex, pskHex, secHex, authPass, user, sec := makeCanaryCredentials()

	// 1. Spin up a real local protoM server with TCP + UDP enabled.
	srv, err := transport.NewServer(transport.ServerConfig{
		Users:         []handshake.User{user},
		DialectSecret: sec,
		Epoch:         currentEpoch(),
		Listen:        "127.0.0.1:0",
		UDPListen:     "127.0.0.1:0",
		AllowPrivate:  true,
		StrangerMin:   80 * time.Millisecond,
		StrangerMax:   150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatalf("srv.Listen: %v", err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })

	// 2. Spin up local TCP echo target and HTTP target.
	tcpEcho, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcpEcho.Close() })
	go func() {
		for {
			c, aerr := tcpEcho.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "protom-desktop-http-ok:"+r.URL.Path)
	}))
	t.Cleanup(httpTarget.Close)

	// 3. Import client JSON profile with SOCKS5 + HTTP + auth.
	link := config.Link{
		Name:          "local-node",
		Server:        srv.Addr().String(),
		Epoch:         currentEpoch(),
		UserID:        user.ID,
		PSK:           user.PSK,
		DialectSecret: sec,
	}
	rawLink := link.String()
	authUser := "deskuser"
	clientJSON := fmt.Sprintf(`{
		"socks5": "127.0.0.1:0",
		"http": "127.0.0.1:0",
		"socks5_auth": {"username": %q, "password": %q},
		"links": [%q]
	}`, authUser, authPass, rawLink)
	canaries := []string{uidHex, pskHex, secHex, authPass, rawLink}

	stateDir := t.TempDir()
	secStore := newTestPersistentSecretBackend()

	impRes := execCLI(context.Background(), secStore, clientJSON, "import", "--name", "LocalE2E", "--state-dir", stateDir)
	if impRes.code != 0 {
		t.Fatalf("import failed: %s", impRes.stderr)
	}
	assertNoCanaries(t, "import e2e", impRes.stdout+impRes.stderr, canaries...)
	var imp importResultJSON
	if err := json.Unmarshal([]byte(impRes.stdout), &imp); err != nil {
		t.Fatal(err)
	}

	// 4. Test `probe` and `diagnose` CLI subcommands against the real server.
	probeRes := execCLI(context.Background(), secStore, "", "probe", "--profile", imp.ID, "--timeout", "5s", "--state-dir", stateDir)
	if probeRes.code != 0 {
		t.Fatalf("probe failed (%d): stdout=%s stderr=%s", probeRes.code, probeRes.stdout, probeRes.stderr)
	}
	assertNoCanaries(t, "probe", probeRes.stdout+probeRes.stderr, canaries...)
	var pr core.ProbeResult
	if err := json.Unmarshal([]byte(probeRes.stdout), &pr); err != nil {
		t.Fatal(err)
	}
	if !pr.Reachable {
		t.Fatalf("expected probe Reachable=true, got %+v", pr)
	}

	diagRes := execCLI(context.Background(), secStore, "", "diagnose", "--profile", imp.ID, "--state-dir", stateDir)
	if diagRes.code != 0 {
		t.Fatalf("diagnose failed (%d): stdout=%s stderr=%s", diagRes.code, diagRes.stdout, diagRes.stderr)
	}
	assertNoCanaries(t, "diagnose", diagRes.stdout+diagRes.stderr, canaries...)

	// 5. Start foreground `protom-desktop start --mode local` with local IPC socket.
	// Use a short socket path in /tmp so Unix sun_path length stays well below 104 bytes.
	ipcDir, err := os.MkdirTemp("", "pm-ipc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(ipcDir) })
	ipcSock := filepath.Join(ipcDir, "ctl.sock")

	readyCh := make(chan string, 1)
	var startOut, startErr syncBuffer
	startCtx, startCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer startCancel()

	startRunner := &appRunner{
		stdin:         strings.NewReader(""),
		stdout:        &startOut,
		stderr:        &startErr,
		secretBackend: secStore,
		onIPCReady: func(ep string) {
			readyCh <- ep
		},
	}

	startExitCh := make(chan int, 1)
	go func() {
		startExitCh <- startRunner.run(startCtx, []string{
			"start",
			"--profile", imp.ID,
			"--mode", "local",
			"--state-dir", stateDir,
			"--ipc-path", ipcSock,
		})
	}()

	select {
	case <-readyCh:
	case code := <-startExitCh:
		t.Fatalf("start exited prematurely with code %d: %s", code, startErr.String())
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for start IPC ready: %s", startErr.String())
	}

	// 6. Query `protom-desktop status --ipc-path`.
	st1 := execCLI(context.Background(), secStore, "", "status", "--ipc-path", ipcSock)
	if st1.code != 0 {
		t.Fatalf("status failed (%d): %s", st1.code, st1.stderr)
	}
	assertNoCanaries(t, "status initial", st1.stdout+st1.stderr, canaries...)
	var snap1 core.Snapshot
	if err := json.Unmarshal([]byte(st1.stdout), &snap1); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if snap1.State != core.StateRunning || snap1.SOCKS5Addr == "" || snap1.HTTPAddr == "" {
		t.Fatalf("unexpected initial snapshot: %+v", snap1)
	}

	// 7. Send real authenticated SOCKS5 TCP traffic through snap1.SOCKS5Addr.
	payload := []byte("desktop-socks5-echo-payload-1234567890")
	echoed, err := socks5AuthEcho(snap1.SOCKS5Addr, authUser, authPass, tcpEcho.Addr().String(), payload)
	if err != nil {
		t.Fatalf("SOCKS5 echo through protoM failed: %v", err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatalf("SOCKS5 echoed %q, want %q", echoed, payload)
	}

	// 8. Send real authenticated HTTP proxy traffic AND HTTP CONNECT traffic through snap1.HTTPAddr.
	proxyURL := &url.URL{
		Scheme: "http",
		User:   url.UserPassword(authUser, authPass),
		Host:   snap1.HTTPAddr,
	}
	hc := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	resp, err := hc.Get(httpTarget.URL + "/hello")
	if err != nil {
		t.Fatalf("HTTP proxy GET failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "protom-desktop-http-ok:/hello" {
		t.Fatalf("HTTP proxy body = %q", string(body))
	}
	hc.CloseIdleConnections()

	connectEcho, err := httpConnectEcho(snap1.HTTPAddr, authUser, authPass, tcpEcho.Addr().String(), []byte("http-connect-echo-ok"))
	if err != nil {
		t.Fatalf("HTTP CONNECT echo failed: %v", err)
	}
	if string(connectEcho) != "http-connect-echo-ok" {
		t.Fatalf("HTTP CONNECT echoed %q", string(connectEcho))
	}

	// 9. Re-check `status` over IPC: payload & wire counters must be > 0 and server_state == ok.
	st2 := execCLI(context.Background(), secStore, "", "status", "--ipc-path", ipcSock)
	if st2.code != 0 {
		t.Fatalf("second status failed: %s", st2.stderr)
	}
	assertNoCanaries(t, "status after traffic", st2.stdout+st2.stderr, canaries...)
	var snap2 core.Snapshot
	if err := json.Unmarshal([]byte(st2.stdout), &snap2); err != nil {
		t.Fatal(err)
	}
	if snap2.Counters.PayloadTxBytes <= 0 || snap2.Counters.PayloadRxBytes <= 0 {
		t.Fatalf("expected positive payload counters, got %+v", snap2.Counters)
	}
	if snap2.Counters.TransportTxBytes <= 0 || snap2.Counters.TransportRxBytes <= 0 {
		t.Fatalf("expected positive transport counters, got %+v", snap2.Counters)
	}
	if snap2.ServerState != core.ServerOK {
		t.Fatalf("ServerState = %q, want ok", snap2.ServerState)
	}

	// 10. Stop session cleanly via `protom-desktop stop --ipc-path`.
	stopRes := execCLI(context.Background(), secStore, "", "stop", "--ipc-path", ipcSock)
	if stopRes.code != 0 {
		t.Fatalf("stop failed (%d): stdout=%s stderr=%s", stopRes.code, stopRes.stdout, stopRes.stderr)
	}
	assertNoCanaries(t, "stop", stopRes.stdout+stopRes.stderr, canaries...)

	select {
	case exitCode := <-startExitCh:
		if exitCode != 0 {
			t.Fatalf("foreground start exited with %d, want 0 (stderr=%s)", exitCode, startErr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for foreground start to exit after IPC stop")
	}

	assertNoCanaries(t, "foreground start logs", startOut.String()+startErr.String(), canaries...)

	// Verify local SOCKS5 and HTTP listeners were torn down cleanly.
	for _, addr := range []string{snap1.SOCKS5Addr, snap1.HTTPAddr} {
		if c, derr := net.DialTimeout("tcp", addr, 150*time.Millisecond); derr == nil {
			c.Close()
			t.Fatalf("listener %s still accepting connections after stop", addr)
		}
	}
}

type fakeProxyDriver struct {
	mu           sync.Mutex
	state        platform.ProxyState
	failRestore  bool
	writeHistory []platform.ProxyState
}

func (d *fakeProxyDriver) Supported() error { return nil }

func (d *fakeProxyDriver) ReadState() (platform.ProxyState, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.state, nil
}

func (d *fakeProxyDriver) WriteState(st platform.ProxyState) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failRestore && !st.Enabled {
		return errors.New("simulated OS proxy restore failure")
	}
	d.state = st.Normalize()
	d.writeHistory = append(d.writeHistory, d.state)
	return nil
}

func TestSystemProxyExternalConflictPreservedAndRestoreFailureExitsNonZero(t *testing.T) {
	_, _, _, _, user, sec := makeCanaryCredentials()
	link := config.Link{
		Name:          "proxy-node",
		Server:        "127.0.0.1:443",
		Epoch:         currentEpoch(),
		UserID:        user.ID,
		PSK:           user.PSK,
		DialectSecret: sec,
	}

	stateDir := t.TempDir()
	secStore := newTestPersistentSecretBackend()
	impRes := execCLI(context.Background(), secStore, link.String()+"\n", "import", "--state-dir", stateDir)
	if impRes.code != 0 {
		t.Fatalf("import failed: %s", impRes.stderr)
	}
	var imp importResultJSON
	_ = json.Unmarshal([]byte(impRes.stdout), &imp)

	// Case A: User modifies proxy settings externally during session -> clean exit 0, user setting preserved.
	t.Run("external conflict preserved", func(t *testing.T) {
		pacOriginal := platform.ProxyState{
			Enabled: true,
			Mode:    platform.ProxyModePAC,
			PACURL:  "http://corp.internal/proxy.pac",
		}.Normalize()
		drv := &fakeProxyDriver{state: pacOriginal}

		ipcDir, _ := os.MkdirTemp("", "pm-sp1-*")
		defer os.RemoveAll(ipcDir)
		ipcSock := filepath.Join(ipcDir, "ctl.sock")

		ready := make(chan string, 1)
		var outBuf, errBuf syncBuffer
		runner := &appRunner{
			stdin:         strings.NewReader(""),
			stdout:        &outBuf,
			stderr:        &errBuf,
			secretBackend: secStore,
			proxyDriver:   drv,
			onIPCReady:    func(ep string) { ready <- ep },
		}
		done := make(chan int, 1)
		go func() {
			done <- runner.run(context.Background(), []string{
				"start", "--profile", imp.ID, "--mode", "system-proxy",
				"--state-dir", stateDir, "--ipc-path", ipcSock,
			})
		}()
		<-ready

		// User changes OS proxy while protoM is running.
		userChoice := platform.ProxyState{
			Enabled: true,
			Mode:    platform.ProxyModeManual,
			HTTP:    platform.ProxyEndpoint{Host: "127.0.0.1", Port: 9999},
			HTTPS:   platform.ProxyEndpoint{Host: "127.0.0.1", Port: 9999},
			Bypass:  platform.DefaultProxyBypass,
		}.Normalize()
		drv.mu.Lock()
		drv.state = userChoice
		drv.mu.Unlock()

		stopRes := execCLI(context.Background(), secStore, "", "stop", "--ipc-path", ipcSock)
		if stopRes.code != 0 {
			t.Fatalf("stop failed on proxy conflict: %s", stopRes.stderr)
		}
		if code := <-done; code != 0 {
			t.Fatalf("start exit code = %d, want 0 (stderr=%s)", code, errBuf.String())
		}
		got, _ := drv.ReadState()
		if !got.Equal(userChoice) {
			t.Fatalf("user proxy choice clobbered: got %+v, want %+v", got, userChoice)
		}
	})

	// Case B: OS proxy restore fails -> non-zero exit code and recovery journal retained!
	t.Run("restore failure retains journal", func(t *testing.T) {
		dirB := t.TempDir()
		impB := execCLI(context.Background(), secStore, link.String()+"\n", "import", "--state-dir", dirB)
		var pB importResultJSON
		_ = json.Unmarshal([]byte(impB.stdout), &pB)

		drv := &fakeProxyDriver{
			state: platform.ProxyState{Enabled: false, Mode: platform.ProxyModeNone},
		}
		ipcDir, _ := os.MkdirTemp("", "pm-sp2-*")
		defer os.RemoveAll(ipcDir)
		ipcSock := filepath.Join(ipcDir, "ctl.sock")

		ready := make(chan string, 1)
		var outBuf, errBuf syncBuffer
		ctx, cancel := context.WithCancel(context.Background())
		runner := &appRunner{
			stdin:         strings.NewReader(""),
			stdout:        &outBuf,
			stderr:        &errBuf,
			secretBackend: secStore,
			proxyDriver:   drv,
			onIPCReady:    func(ep string) { ready <- ep },
		}
		done := make(chan int, 1)
		go func() {
			done <- runner.run(ctx, []string{
				"start", "--profile", pB.ID, "--mode", "system-proxy",
				"--state-dir", dirB, "--ipc-path", ipcSock,
			})
		}()
		<-ready

		drv.mu.Lock()
		drv.failRestore = true
		drv.mu.Unlock()

		cancel()
		if code := <-done; code == 0 {
			t.Fatalf("expected non-zero exit when system proxy restore fails")
		}
		pm, _ := platform.NewProxyManager(dirB, drv)
		if _, err := os.Stat(pm.JournalPath()); err != nil {
			t.Fatalf("expected recovery journal %s to be retained on failed restore: %v", pm.JournalPath(), err)
		}
	})
}

type stubTunDevice struct {
	name   string
	mtu    int
	closed chan struct{}
	once   sync.Once
}

func newStubTunDevice(name string, mtu int) *stubTunDevice {
	return &stubTunDevice{name: name, mtu: mtu, closed: make(chan struct{})}
}

func (d *stubTunDevice) ReadPacket([]byte) (int, error) {
	<-d.closed
	return 0, os.ErrClosed
}

func (d *stubTunDevice) WritePacket(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	default:
		return len(p), nil
	}
}

func (d *stubTunDevice) MTU() int     { return d.mtu }
func (d *stubTunDevice) Name() string { return d.name }
func (d *stubTunDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

func TestPrivilegedHelperAllowlistAndTunDomainPinRejection(t *testing.T) {
	// 1. Helper exposes ONLY tun.up, tun.down, tun.status and rejects unknown/secret params.
	ipcDir, err := os.MkdirTemp("", "pm-hlp-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(ipcDir)
	hlpSock := filepath.Join(ipcDir, "helper.sock")

	var opened atomic.Int32
	ready := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var outBuf, errBuf syncBuffer
	runner := &appRunner{
		stdin:      strings.NewReader(""),
		stdout:     &outBuf,
		stderr:     &errBuf,
		onIPCReady: func(ep string) { ready <- ep },
		openTun: func(cfg platform.TunConfig) (platform.TunDevice, error) {
			opened.Add(1)
			return newStubTunDevice(cfg.Name, cfg.MTU), nil
		},
	}
	done := make(chan int, 1)
	go func() {
		done <- runner.run(ctx, []string{"helper", "--ipc-path", hlpSock})
	}()
	<-ready

	// Forbidden op on helper (`status`, `ping`) must be rejected.
	badOpResp, err := platform.CallIPC(context.Background(), hlpSock, platform.IPCRequest{Op: platform.IPCOpStatus})
	if err != nil {
		t.Fatalf("CallIPC status: %v", err)
	}
	if badOpResp.OK {
		t.Fatalf("expected helper to reject non-tun operation 'status'")
	}

	// Secret/unknown fields in tun.up must be rejected before openTun.
	secretParams := json.RawMessage(`{"name":"pmtest0","psk":"deadbeef"}`)
	badUp, err := platform.CallIPC(context.Background(), hlpSock, platform.IPCRequest{Op: platform.IPCOpTunUp, Params: secretParams})
	if err != nil {
		t.Fatal(err)
	}
	if badUp.OK || opened.Load() != 0 {
		t.Fatalf("expected helper to reject unknown field 'psk' in tun.up: %+v", badUp)
	}

	// Valid tun.up -> tun.status -> tun.down lifecycle.
	upParams := json.RawMessage(`{"name":"pmutest0","mtu":1400,"ipv4_cidr":"198.18.240.1/30","dns_servers":["198.18.240.2"]}`)
	upResp, err := platform.CallIPC(context.Background(), hlpSock, platform.IPCRequest{Op: platform.IPCOpTunUp, Params: upParams})
	if err != nil || !upResp.OK {
		t.Fatalf("tun.up failed: err=%v resp=%+v", err, upResp)
	}

	stResp, err := platform.CallIPC(context.Background(), hlpSock, platform.IPCRequest{Op: platform.IPCOpTunStatus})
	if err != nil || !stResp.OK {
		t.Fatalf("tun.status failed: err=%v resp=%+v", err, stResp)
	}
	var hst helperTunStatus
	_ = json.Unmarshal(stResp.Result, &hst)
	if !hst.Active || hst.Name != "pmutest0" {
		t.Fatalf("unexpected helper status: %+v", hst)
	}

	downResp, err := platform.CallIPC(context.Background(), hlpSock, platform.IPCRequest{Op: platform.IPCOpTunDown})
	if err != nil || !downResp.OK {
		t.Fatalf("tun.down failed: err=%v resp=%+v", err, downResp)
	}

	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("helper exit = %d, want 0", code)
	}

	// 2. Start --mode tun with a strict domain pin must fail BEFORE openTun is ever invoked.
	_, _, _, _, user, sec := makeCanaryCredentials()
	l1 := config.Link{Name: "n1", Server: "127.0.0.1:443", Epoch: currentEpoch(), UserID: user.ID, PSK: user.PSK, DialectSecret: sec}
	pinJSON := fmt.Sprintf(`{
		"socks5": "127.0.0.1:0",
		"links": [%q],
		"balance": {"mode": "site", "pin": {"strict.example.org": "n1"}}
	}`, l1.String())

	stateDir := t.TempDir()
	secStore := newTestPersistentSecretBackend()
	impRes := execCLI(context.Background(), secStore, pinJSON, "import", "--state-dir", stateDir)
	var imp importResultJSON
	_ = json.Unmarshal([]byte(impRes.stdout), &imp)

	var tunOpenCalls atomic.Int32
	var tunOut, tunErr syncBuffer
	tunRunner := &appRunner{
		stdin:         strings.NewReader(""),
		stdout:        &tunOut,
		stderr:        &tunErr,
		secretBackend: secStore,
		openTun: func(cfg platform.TunConfig) (platform.TunDevice, error) {
			tunOpenCalls.Add(1)
			return newStubTunDevice(cfg.Name, cfg.MTU), nil
		},
	}
	ctlSock := filepath.Join(ipcDir, "tun-pin.sock")
	code := tunRunner.run(context.Background(), []string{
		"start", "--profile", imp.ID, "--mode", "tun",
		"--state-dir", stateDir, "--ipc-path", ctlSock,
	})
	if code == 0 {
		t.Fatalf("expected start --mode tun with domain pin to fail")
	}
	if tunOpenCalls.Load() != 0 {
		t.Fatalf("openTun was called %d times despite strict domain pin!", tunOpenCalls.Load())
	}
}

func socks5AuthEcho(proxyAddr, user, pass, targetAddr string, payload []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Greeting offering username/password auth (0x02).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return nil, err
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		return nil, err
	}
	if greet[0] != 0x05 || greet[1] != 0x02 {
		return nil, fmt.Errorf("unexpected SOCKS5 method %x", greet)
	}

	// RFC 1929 username/password subnegotiation.
	authReq := make([]byte, 0, 3+len(user)+len(pass))
	authReq = append(authReq, 0x01, byte(len(user)))
	authReq = append(authReq, user...)
	authReq = append(authReq, byte(len(pass)))
	authReq = append(authReq, pass...)
	if _, err := conn.Write(authReq); err != nil {
		return nil, err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(conn, authResp[:]); err != nil {
		return nil, err
	}
	if authResp[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 auth failed: %x", authResp)
	}

	// CONNECT request to target IPv4:port.
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host).To4()
	var port uint16
	_, _ = fmt.Sscanf(portStr, "%d", &port)

	req := make([]byte, 0, 10)
	req = append(req, 0x05, 0x01, 0x00, 0x01)
	req = append(req, ip...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], port)
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return nil, err
	}
	if rep[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 connect reply code %d", rep[1])
	}

	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	out := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, out); err != nil {
		return nil, err
	}
	return out, nil
}

func httpConnectEcho(proxyAddr, user, pass, targetAddr string, payload []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	creds := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n",
		targetAddr, targetAddr, creds)
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CONNECT status = %d", resp.StatusCode)
	}
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	out := make([]byte, len(payload))
	if _, err := io.ReadFull(br, out); err != nil {
		return nil, err
	}
	return out, nil
}
