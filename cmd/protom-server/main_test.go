package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/config"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/transport"
)

func TestLinkAddress(t *testing.T) {
	for _, c := range []struct {
		public, listen, server string
		lo, hi                 int
		ok                     bool
	}{
		{"203.0.113.10", "0.0.0.0:443", "203.0.113.10:443", 0, 0, true},
		{"203.0.113.10:8443", "0.0.0.0:443", "203.0.113.10:8443", 0, 0, true}, // behind port forwarding
		{"203.0.113.10", "0.0.0.0:20000-20100", "203.0.113.10:20000", 20000, 20100, true},
		{"2001:db8::1", "[::]:443", "[2001:db8::1]:443", 0, 0, true},
		{"203.0.113.10:443", "0.0.0.0:20000-20100", "", 0, 0, false},
		{"203.0.113.10:abc", "0.0.0.0:443", "", 0, 0, false},
		{"203.0.113.10:0", "0.0.0.0:443", "", 0, 0, false},
		{"203.0.113.10", "0.0.0.0:0", "", 0, 0, false},
	} {
		server, lo, hi, err := linkAddress(c.public, c.listen)
		if (err == nil) != c.ok || server != c.server || lo != c.lo || hi != c.hi {
			t.Errorf("%s with %s: %s %d %d %v", c.public, c.listen, server, lo, hi, err)
		}
	}
}

// -init makes a ready folder: secrets and a starter config that loads, next
// to the config path; it never overwrites.
func TestInitMakesAFolder(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "server.json")
	if err := initFiles(cfg); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"dialect.secret", "users.json", "server.json"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", f, st.Mode().Perm())
		}
	}
	c, err := config.LoadServer(cfg)
	if err != nil {
		t.Fatalf("starter config does not load: %v", err)
	}
	if _, err := config.LoadUsers(c.UsersFile); err != nil {
		t.Fatal(err)
	}
	if !c.NoShield() {
		t.Fatal("new installations must start with the shield disabled")
	}
	secret, err := config.LoadSecret(c.SecretFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		c.OpeningShield = &enabled
		var output bytes.Buffer
		if err := printLinks(&output, c, secret, "example.org", "", ""); err != nil {
			t.Fatal(err)
		}
		link, err := config.ParseLink(output.String())
		if err != nil || link.NoShield == enabled {
			t.Fatalf("opening_shield=%t: link gives NoShield=%t, err=%v", enabled, link.NoShield, err)
		}
	}
	if err := initFiles(cfg); err == nil {
		t.Fatal("a second -init overwrote the secrets")
	}

	// An existing config is kept.
	dir2 := t.TempDir()
	cfg2 := filepath.Join(dir2, "server.json")
	os.WriteFile(cfg2, []byte("mine"), 0o600)
	if err := initFiles(cfg2); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(cfg2); string(b) != "mine" {
		t.Fatal("-init overwrote an existing config")
	}
}

func TestUnitText(t *testing.T) {
	root := unitText("/root/protoM/protom-server", "/root/protoM/server.json", "")
	for _, want := range []string{
		"WorkingDirectory=/root/protoM\n",
		"ExecStart=/root/protoM/protom-server -config /root/protoM/server.json\n",
		"CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n",
		"ProtectHome=read-only\n",
		"ReadWritePaths=/root/protoM\n",
	} {
		if !strings.Contains(root, want) {
			t.Errorf("root unit lacks %q:\n%s", want, root)
		}
	}
	if strings.Contains(root, "User=") {
		t.Error("root-owned folder got a User= line")
	}
	opt := unitText("/opt/protom/protom-server", "/opt/protom/server.json", "protom")
	for _, want := range []string{"User=protom\n", "AmbientCapabilities=CAP_NET_BIND_SERVICE\n", "ProtectHome=true\n"} {
		if !strings.Contains(opt, want) {
			t.Errorf("user unit lacks %q:\n%s", want, opt)
		}
	}
	spaced := unitText("/home/alice/my protoM/protom-server", "/home/alice/my protoM/server.json", "alice")
	for _, want := range []string{
		"WorkingDirectory=/home/alice/my protoM\n",
		`ExecStart="/home/alice/my protoM/protom-server" -config "/home/alice/my protoM/server.json"`,
		`ReadWritePaths="/home/alice/my protoM"`,
	} {
		if !strings.Contains(spaced, want) {
			t.Errorf("spaced unit lacks %q:\n%s", want, spaced)
		}
	}
}

func TestPrintUsers(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "server.json")
	if err := initFiles(cfgPath); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := printUsers(&buf, filepath.Join(dir, "users.json")); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.HasPrefix(out, "default\t") {
		t.Fatalf("unexpected printUsers output: %q", out)
	}
}

// Regression for BUG-03 & TEST-03: real protom-server process handling SIGTERM
// gracefully with an active stream, refusing new connections while draining,
// exiting with code 0 and without spurious accept errors; plus forced shutdown
// on a second SIGTERM.
func TestRealServerGracefulShutdownProcess(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "protom-server")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build protom-server: %v\n%s", err, out)
	}

	// Reserve a free loopback port.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvAddr := probeLn.Addr().String()
	probeLn.Close()

	cfgPath := filepath.Join(dir, "server.json")
	if err := initFiles(cfgPath); err != nil {
		t.Fatal(err)
	}
	cfgJSON, _ := json.Marshal(map[string]any{
		"listen":        srvAddr,
		"epoch":         "graceful-test",
		"allow_private": true,
	})
	if err := os.WriteFile(cfgPath, cfgJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	// Check -test-config passes on valid config and fails on replay_file == users.json (BUG-01).
	if out, err := exec.Command(bin, "-config", cfgPath, "-test-config").CombinedOutput(); err != nil {
		t.Fatalf("-test-config failed on valid config: %v\n%s", err, out)
	}
	badCfgPath := filepath.Join(dir, "bad.json")
	badJSON, _ := json.Marshal(map[string]any{
		"listen":      srvAddr,
		"epoch":       "graceful-test",
		"replay_file": "users.json",
	})
	os.WriteFile(badCfgPath, badJSON, 0o600)
	usersBefore, _ := os.ReadFile(filepath.Join(dir, "users.json"))
	if _, err := exec.Command(bin, "-config", badCfgPath, "-test-config").CombinedOutput(); err == nil {
		t.Fatal("-test-config accepted replay_file == users.json")
	}
	if _, err := exec.Command(bin, "-config", badCfgPath).CombinedOutput(); err == nil {
		t.Fatal("server started with replay_file == users.json")
	}
	usersAfter, _ := os.ReadFile(filepath.Join(dir, "users.json"))
	if !bytes.Equal(usersBefore, usersAfter) {
		t.Fatal("users.json was modified despite file conflict")
	}

	// Start a local echo backend.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { defer c.Close(); io.Copy(c, c) }(c)
		}
	}()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPort, _ := strconv.Atoi(echoPortStr)

	secret, _ := config.LoadSecret(filepath.Join(dir, "dialect.secret"))
	users, _ := config.LoadUsers(filepath.Join(dir, "users.json"))

	// Launch real server process.
	var stderr bytes.Buffer
	cmd := exec.Command(bin, "-config", cfgPath)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Wait until listening.
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", srvAddr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			t.Fatalf("server did not start: %s", stderr.String())
		}
		time.Sleep(25 * time.Millisecond)
	}

	cli := transport.NewClient(transport.ClientConfig{
		Server:        srvAddr,
		User:          handshake.User{ID: users[0].ID, PSK: users[0].PSK},
		DialectSecret: secret,
		Epoch:         "graceful-test",
		NoShield:      true,
	})
	defer cli.Close()
	st, err := cli.Open(mux.Addr{ATYP: 1, Host: echoHost, Port: uint16(echoPort)}, nil)
	if err != nil {
		cmd.Process.Kill()
		t.Fatalf("Open: %v", err)
	}
	// Send SIGTERM while stream is still alive.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)

	// New TCP connections must no longer be accepted.
	if c, err := net.DialTimeout("tcp", srvAddr, 200*time.Millisecond); err == nil {
		c.Close()
		cmd.Process.Kill()
		t.Fatal("server still accepting connections after SIGTERM")
	}

	// Active stream must still finish its echo cleanly during grace window!
	if _, err := st.Write([]byte("still-alive")); err != nil {
		cmd.Process.Kill()
		t.Fatalf("active stream write failed during graceful drain: %v", err)
	}
	buf := make([]byte, 11)
	if _, err := io.ReadFull(st, buf); err != nil || string(buf) != "still-alive" {
		cmd.Process.Kill()
		t.Fatalf("active stream read failed during graceful drain: %q, %v", buf, err)
	}
	st.Close()

	// Process must exit cleanly with code 0 and no spurious accept errors.
	if err := cmd.Wait(); err != nil {
		t.Fatalf("server exited with error after graceful SIGTERM: %v\nlogs:\n%s", err, stderr.String())
	}
	if strings.Contains(stderr.String(), "use of closed network connection") || strings.Contains(stderr.String(), "serve:") {
		t.Fatalf("spurious shutdown error in server logs:\n%s", stderr.String())
	}

	// Second check: two SIGTERMs force immediate exit while a stream is held open.
	stderr.Reset()
	cmd2 := exec.Command(bin, "-config", cfgPath)
	cmd2.Stderr = &stderr
	if err := cmd2.Start(); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", srvAddr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			cmd2.Process.Kill()
			t.Fatalf("second server did not start: %s", stderr.String())
		}
		time.Sleep(25 * time.Millisecond)
	}
	cli2 := transport.NewClient(transport.ClientConfig{
		Server:        srvAddr,
		User:          handshake.User{ID: users[0].ID, PSK: users[0].PSK},
		DialectSecret: secret,
		Epoch:         "graceful-test",
		NoShield:      true,
	})
	defer cli2.Close()
	if _, err := cli2.Open(mux.Addr{ATYP: 1, Host: echoHost, Port: uint16(echoPort)}, nil); err != nil {
		cmd2.Process.Kill()
		t.Fatal(err)
	}
	startForce := time.Now()
	cmd2.Process.Signal(syscall.SIGTERM)
	time.Sleep(150 * time.Millisecond)
	cmd2.Process.Signal(syscall.SIGTERM)
	if err := cmd2.Wait(); err != nil {
		t.Fatalf("forced shutdown exited with error: %v\nlogs:\n%s", err, stderr.String())
	}
	if time.Since(startForce) > 2*time.Second {
		t.Fatalf("second SIGTERM did not force immediate shutdown: took %v", time.Since(startForce))
	}
}

func TestInitKeepsPartialInstallation(t *testing.T) {
	for _, existing := range []string{"users.json", "dialect.secret"} {
		t.Run(existing, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, existing)
			if err := os.WriteFile(path, []byte("keep these keys"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := initFiles(filepath.Join(dir, "server.json")); err == nil {
				t.Fatal("initialized over existing keys")
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != "keep these keys" {
				t.Fatal("existing file changed")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Fatal("partial files left after failure")
			}
		})
	}
}

func TestInitRollsBackOnConfigFailure(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "server.json")
	if err := os.Mkdir(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	if err := initFiles(cfg); err == nil {
		t.Fatal("accepted directory as configuration file")
	}
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	if err := initFiles(cfg); err != nil {
		t.Fatalf("retry after fixing config: %v", err)
	}
}

func reservePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestRealServerMetricsAdminAPIAndSub(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "protom-server")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build protom-server: %v\n%s", err, out)
	}

	srvAddr := reservePort(t)
	metricsAddr := reservePort(t)
	adminAddr := reservePort(t)

	cfgPath := filepath.Join(dir, "server.json")
	if err := initFiles(cfgPath); err != nil {
		t.Fatal(err)
	}

	// Refuse non-loopback admin_listen without TLS in -test-config.
	unsafeCfgPath := filepath.Join(dir, "unsafe.json")
	unsafeJSON, _ := json.Marshal(map[string]any{
		"listen":       srvAddr,
		"epoch":        "unsafe-test",
		"admin_listen": "0.0.0.0:9999",
		"admin_token":  "tok",
	})
	os.WriteFile(unsafeCfgPath, unsafeJSON, 0o600)
	if _, err := exec.Command(bin, "-config", unsafeCfgPath, "-test-config").CombinedOutput(); err == nil {
		t.Fatal("-test-config accepted non-loopback admin_listen without TLS")
	}

	cfgJSON, _ := json.Marshal(map[string]any{
		"listen":             srvAddr,
		"epoch":              "metrics-admin-test",
		"allow_private":      true,
		"admin_token":        "test-admin-secret",
		"sub_public_addr":    srvAddr,
		"sub_title":          "Test Node",
		"sub_interval_hours": 6,
	})
	if err := os.WriteFile(cfgPath, cfgJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	cmd := exec.Command(bin, "-config", cfgPath, "-metrics-listen", metricsAddr, "-admin-listen", adminAddr)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	}()

	// Wait for /metrics to be ready.
	var metricsBody string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + metricsAddr + "/metrics")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				metricsBody = string(b)
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if metricsBody == "" {
		t.Fatalf("metrics did not become ready:\n%s", stderr.String())
	}
	for _, want := range []string{
		"protom_server_build_info",
		"protom_server_uptime_seconds",
		"protom_server_active_sessions",
		"protom_server_active_streams",
		`protom_server_handshakes_total{result="ok"}`,
		`protom_server_bytes_total{direction="tx"}`,
		`protom_server_udp_packets_total{direction="tx"}`,
		`protom_server_user_active_sessions{user="default"}`,
	} {
		if !strings.Contains(metricsBody, want) {
			t.Errorf("/metrics missing %q\nbody:\n%s", want, metricsBody)
		}
	}

	// Admin API: create user live and verify /sub/{token} parses cleanly.
	reqBody := strings.NewReader(`{"name":"apiuser","quota_bytes":1048576}`)
	req, _ := http.NewRequest(http.MethodPost, "http://"+adminAddr+"/api/v1/users", reqBody)
	req.Header.Set("Authorization", "Bearer test-admin-secret")
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Name            string `json:"name"`
		Link            string `json:"link"`
		SubscriptionURL string `json:"subscription_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || created.Name != "apiuser" || created.Link == "" {
		t.Fatalf("create user failed: status=%d %+v", resp.StatusCode, created)
	}

	subResp, err := http.Get("http://" + adminAddr + created.SubscriptionURL)
	if err != nil {
		t.Fatal(err)
	}
	subBody, _ := io.ReadAll(subResp.Body)
	subResp.Body.Close()
	if subResp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d", created.SubscriptionURL, subResp.StatusCode)
	}
	if subResp.Header.Get("Profile-Title") != "Test Node" || subResp.Header.Get("Profile-Update-Interval") != "6" {
		t.Fatal("unexpected subscription title or update interval")
	}
	if got := subResp.Header.Get("Subscription-Userinfo"); got != "upload=0; download=0; total=1048576; expire=0" {
		t.Fatalf("unexpected subscription userinfo: %q", got)
	}
	rawSub, err := base64.StdEncoding.DecodeString(string(subBody))
	if err != nil {
		t.Fatalf("invalid subscription body encoding: %v", err)
	}
	line, ok := strings.CutSuffix(string(rawSub), "\n")
	if !ok || strings.Contains(line, "\n") {
		t.Fatal("expected a single newline-terminated subscription profile")
	}
	if _, err := config.ParseLink(line); err != nil {
		t.Fatalf("invalid subscription profile: %v", err)
	}

	// Verify /metrics now exposes apiuser's quota.
	mResp, err := http.Get("http://" + metricsAddr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	mBytes, _ := io.ReadAll(mResp.Body)
	mResp.Body.Close()
	if !strings.Contains(string(mBytes), `protom_server_user_quota_bytes{user="apiuser"} 1048576`) {
		t.Fatalf("apiuser quota missing from /metrics:\n%s", string(mBytes))
	}
}
