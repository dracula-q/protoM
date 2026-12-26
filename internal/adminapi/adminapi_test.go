package adminapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/config"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/transport"
)

func makeInitialUsersFile(t *testing.T) (string, config.NamedUser) {
	t.Helper()
	var u config.NamedUser
	u.Name = "seed"
	rand.Read(u.Keys.ID[:])
	rand.Read(u.Keys.PSK[:])
	tok, err := config.GenerateSubToken()
	if err != nil {
		t.Fatal(err)
	}
	u.SubToken = tok
	path := filepath.Join(t.TempDir(), "users.json")
	if err := config.SaveNamedUsers(path, []config.NamedUser{u}); err != nil {
		t.Fatal(err)
	}
	return path, u
}

func startTestEcho(t *testing.T) (mux.Addr, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	h, ps, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(ps)
	return mux.Addr{ATYP: 1, Host: h, Port: uint16(p)}, func() { ln.Close() }
}

func TestValidateConfigSafeguards(t *testing.T) {
	usersPath, seed := makeInitialUsersFile(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv, err := transport.NewServer(transport.ServerConfig{
		Accounts:      AccountsFromUsers([]config.NamedUser{seed}),
		DialectSecret: secret,
		Epoch:         "safeguard",
		Listen:        "127.0.0.1:0",
		NoShield:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Missing token on loopback must fail.
	if err := ValidateConfig(Config{
		AdminListen: "127.0.0.1:0",
		UsersFile:   usersPath,
		Backend:     srv,
	}); err == nil {
		t.Fatal("accepted AdminListen without token")
	}

	// Non-loopback without TLS must fail.
	for _, addr := range []string{"0.0.0.0:9090", ":9090", "[::]:9090", "192.0.2.10:9090"} {
		if err := ValidateConfig(Config{
			AdminListen: addr,
			Token:       "strong-token",
			UsersFile:   usersPath,
			Backend:     srv,
		}); err == nil {
			t.Errorf("accepted non-loopback AdminListen %q without TLS", addr)
		}
	}

	// Loopback with token succeeds.
	if err := ValidateConfig(Config{
		AdminListen: "127.0.0.1:0",
		Token:       "strong-token",
		UsersFile:   usersPath,
		Backend:     srv,
	}); err != nil {
		t.Fatalf("rejected valid loopback config: %v", err)
	}
}

func TestAdminAPILiveLifecycleAndSubscriptionEndToEnd(t *testing.T) {
	usersPath, seed := makeInitialUsersFile(t)
	var secret [32]byte
	rand.Read(secret[:])

	srv, err := transport.NewServer(transport.ServerConfig{
		Accounts:      AccountsFromUsers([]config.NamedUser{seed}),
		DialectSecret: secret,
		Epoch:         "admin-e2e",
		Listen:        "127.0.0.1:0",
		AllowPrivate:  true,
		NoShield:      true,
		StrangerMin:   80 * time.Millisecond,
		StrangerMax:   120 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Serve()

	echoAddr, stopEcho := startTestEcho(t)
	defer stopEcho()

	token := "super-secret-admin-token"
	svc, err := New(Config{
		AdminListen:      "127.0.0.1:0",
		Token:            token,
		SubPublicAddr:    srv.Addr().String(),
		SubTitle:         "Сервер Москва",
		SubIntervalHours: 12,
		ServerListen:     srv.Addr().String(),
		Epoch:            "admin-e2e",
		NoShield:         true,
		DialectSecret:    secret,
		UsersFile:        usersPath,
		Version:          "1.0",
		Backend:          srv,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(); err != nil {
		t.Fatal(err)
	}
	defer svc.Shutdown(context.Background())

	httpClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	baseURL := "http://" + svc.AdminAddr().String()
	doReq := func(method, path string, body any, auth string) *http.Response {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			r = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, baseURL+path, r)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Unauthenticated and wrong-token requests must return 401.
	for _, auth := range []string{"", "Bearer wrong-token", "Basic dXNlcjpwYXNz"} {
		resp := doReq(http.MethodGet, "/api/v1/status", nil, auth)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("auth=%q status = %d, want 401", auth, resp.StatusCode)
		}
	}

	bearer := "Bearer " + token

	// 2. GET /api/v1/status
	resp := doReq(http.MethodGet, "/api/v1/status", nil, bearer)
	var st statusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.Version != "1.0" || st.UserCount != 1 {
		t.Fatalf("status = %d, %+v", resp.StatusCode, st)
	}

	// 3. POST /api/v1/users — create "alice" live without restart.
	expire := time.Now().Add(24 * time.Hour).Unix()
	resp = doReq(http.MethodPost, "/api/v1/users", map[string]any{
		"name":        "alice",
		"quota_bytes": int64(10 << 20),
		"expire_unix": expire,
	}, bearer)
	var created createUserResponse
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/users status = %d", resp.StatusCode)
	}
	if created.Name != "alice" || !created.Enabled || created.Link == "" || !strings.HasPrefix(created.SubscriptionURL, "/sub/") {
		t.Fatalf("unexpected create response: %+v", created)
	}

	// Verify link parses and alice can connect LIVE immediately!
	link, err := config.ParseLink(created.Link)
	if err != nil {
		t.Fatalf("ParseLink: %v", err)
	}
	cli := transport.NewClient(transport.ClientConfig{
		Server:         link.Server,
		User:           handshake.User{ID: link.UserID, PSK: link.PSK},
		DialectSecret:  link.DialectSecret,
		Epoch:          link.Epoch,
		NoShield:       link.NoShield,
		ConnectTimeout: 2 * time.Second,
	})
	defer cli.Close()
	stream, err := cli.Open(echoAddr, nil)
	if err != nil {
		t.Fatalf("newly created user failed to connect live: %v", err)
	}
	msg := bytes.Repeat([]byte("A"), 2048)
	if _, err := stream.Write(msg); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(stream, buf); err != nil {
		t.Fatalf("read: %v", err)
	}

	// A client can read the entire echo before the server's Write returns
	// and countingConn accounts for it. Synchronize before sampling the API.
	deadline := time.Now().Add(2 * time.Second)
	for {
		accounted := false
		for _, u := range srv.MetricsSnapshot().Users {
			if u.ID == link.UserID && u.DownloadBytes >= int64(len(msg)) {
				accounted = true
				break
			}
		}
		if accounted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("echo was not accounted for within 2 seconds")
		}
		time.Sleep(time.Millisecond)
	}

	// 4. GET /api/v1/users — check accounting & ensure PSK is NEVER leaked!
	resp = doReq(http.MethodGet, "/api/v1/users", nil, bearer)
	rawList, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/users status = %d", resp.StatusCode)
	}
	if strings.Contains(string(rawList), hex.EncodeToString(link.PSK[:])) {
		t.Fatal("GET /api/v1/users leaked raw PSK!")
	}
	if strings.Contains(string(rawList), hex.EncodeToString(secret[:])) {
		t.Fatal("GET /api/v1/users leaked dialect secret!")
	}
	var listResp struct {
		Users []UserView `json:"users"`
	}
	if err := json.Unmarshal(rawList, &listResp); err != nil {
		t.Fatal(err)
	}
	var aliceView *UserView
	for i := range listResp.Users {
		if listResp.Users[i].Name == "alice" {
			aliceView = &listResp.Users[i]
			break
		}
	}
	if aliceView == nil || aliceView.ActiveSessions < 1 || aliceView.UploadBytes < 2048 || aliceView.DownloadBytes < 2048 {
		t.Fatalf("unexpected alice view: %+v", aliceView)
	}

	// 5. Check the subscription provider's wire contract independently of clients.
	subResp, err := httpClient.Get(baseURL + created.SubscriptionURL)
	if err != nil {
		t.Fatal(err)
	}
	subBody, _ := io.ReadAll(subResp.Body)
	subResp.Body.Close()
	if subResp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d", created.SubscriptionURL, subResp.StatusCode)
	}
	if cc := subResp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", cc)
	}
	wantTitle := "base64:" + base64.StdEncoding.EncodeToString([]byte("Сервер Москва"))
	if got := subResp.Header.Get("Profile-Title"); got != wantTitle {
		t.Fatalf("Profile-Title = %q, want %q", got, wantTitle)
	}
	if got := subResp.Header.Get("Profile-Update-Interval"); got != "12" {
		t.Fatalf("Profile-Update-Interval = %q, want 12", got)
	}
	info := subResp.Header.Get("Subscription-Userinfo")
	var upload, download, total, expires int64
	n, err := fmt.Sscanf(info, "upload=%d; download=%d; total=%d; expire=%d", &upload, &download, &total, &expires)
	if err != nil || n != 4 || upload < 2048 || download < 2048 || total != 10<<20 || expires != expire {
		t.Fatalf("unexpected subscription userinfo: %q (%v)", info, err)
	}
	rawSub, err := base64.StdEncoding.DecodeString(string(subBody))
	if err != nil {
		t.Fatalf("invalid subscription body encoding: %v", err)
	}
	line, ok := strings.CutSuffix(string(rawSub), "\n")
	if !ok || strings.Contains(line, "\n") {
		t.Fatal("expected a single newline-terminated subscription profile")
	}
	parsedLink, err := config.ParseLink(line)
	if err != nil || parsedLink.Server != srv.Addr().String() || parsedLink.UserID != link.UserID || parsedLink.PSK != link.PSK {
		t.Fatalf("subscription profile mismatch (parse error: %v)", err)
	}

	// Also test ?raw=1 returns plain protom:// link directly.
	rawSubResp, err := httpClient.Get(baseURL + created.SubscriptionURL + "?raw=1")
	if err != nil {
		t.Fatal(err)
	}
	rawSubBody, _ := io.ReadAll(rawSubResp.Body)
	rawSubResp.Body.Close()
	if !strings.HasPrefix(string(rawSubBody), "protom://") {
		t.Fatalf("?raw=1 did not return plain protom:// link: %q", string(rawSubBody))
	}

	// 6. PATCH /api/v1/users/alice {enabled: false} must IMMEDIATELY kick alice AND disable /sub/{token}!
	resp = doReq(http.MethodPatch, "/api/v1/users/alice", map[string]any{"enabled": false}, bearer)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH disable status = %d", resp.StatusCode)
	}
	readDone := make(chan error, 1)
	go func() {
		_, err := stream.Read(make([]byte, 16))
		readDone <- err
	}()
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("disabled user stream stayed open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("disabled user active session was not kicked")
	}
	stream.Close()

	// Disabled user's subscription URL must return 404.
	subDisabledResp, err := httpClient.Get(baseURL + created.SubscriptionURL)
	if err != nil {
		t.Fatal(err)
	}
	subDisabledResp.Body.Close()
	if subDisabledResp.StatusCode != http.StatusNotFound {
		t.Fatalf("disabled user /sub status = %d, want 404", subDisabledResp.StatusCode)
	}

	// 7. PATCH re-enable + reset_traffic!
	resp = doReq(http.MethodPatch, "/api/v1/users/alice", map[string]any{
		"enabled":       true,
		"reset_traffic": true,
	}, bearer)
	var patched UserView
	if err := json.NewDecoder(resp.Body).Decode(&patched); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !patched.Enabled || patched.UploadBytes != 0 || patched.DownloadBytes != 0 {
		t.Fatalf("PATCH re-enable+reset = %d, %+v", resp.StatusCode, patched)
	}

	// 8. POST /api/v1/users/alice/rotate-sub — old token 404, new token 200!
	resp = doReq(http.MethodPost, "/api/v1/users/alice/rotate-sub", nil, bearer)
	var rotated struct {
		Name            string `json:"name"`
		SubscriptionURL string `json:"subscription_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rotated); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || rotated.SubscriptionURL == created.SubscriptionURL {
		t.Fatalf("rotate-sub = %d, %+v", resp.StatusCode, rotated)
	}
	oldSub, _ := httpClient.Get(baseURL + created.SubscriptionURL)
	oldSub.Body.Close()
	if oldSub.StatusCode != http.StatusNotFound {
		t.Fatalf("old sub token still works: %d", oldSub.StatusCode)
	}
	newSub, _ := httpClient.Get(baseURL + rotated.SubscriptionURL)
	newSub.Body.Close()
	if newSub.StatusCode != http.StatusOK {
		t.Fatalf("new sub token status = %d, want 200", newSub.StatusCode)
	}

	// 9. DELETE /api/v1/users/alice — removes from disk, kicks active session, blocks reconnect.
	cli2 := transport.NewClient(transport.ClientConfig{
		Server:         link.Server,
		User:           handshake.User{ID: link.UserID, PSK: link.PSK},
		DialectSecret:  link.DialectSecret,
		Epoch:          link.Epoch,
		NoShield:       link.NoShield,
		ConnectTimeout: 600 * time.Millisecond,
	})
	defer cli2.Close()
	st2, err := cli2.Open(echoAddr, nil)
	if err != nil {
		t.Fatalf("re-enabled alice Open: %v", err)
	}
	resp = doReq(http.MethodDelete, "/api/v1/users/alice", nil, bearer)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE status = %d", resp.StatusCode)
	}
	readDone2 := make(chan error, 1)
	go func() {
		_, err := st2.Read(make([]byte, 16))
		readDone2 <- err
	}()
	select {
	case err := <-readDone2:
		if err == nil {
			t.Fatal("deleted user stream stayed open")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("deleted user session was not kicked")
	}
	st2.Close()

	// Verify persisted users.json has only "seed".
	diskUsers, err := config.LoadNamedUsers(usersPath)
	if err != nil || len(diskUsers) != 1 || diskUsers[0].Name != "seed" {
		t.Fatalf("unexpected users.json after delete: %+v, %v", diskUsers, err)
	}
}

func TestAdminAPIMTLSAndDedicatedSubListener(t *testing.T) {
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.pem")
	os.WriteFile(caFile, caPEM, 0o600)

	writeKeyCert := func(prefix string, isServer bool) (string, string, tls.Certificate) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: prefix},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if isServer {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, _ := x509.MarshalECPrivateKey(key)
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		cPath := filepath.Join(dir, prefix+".crt")
		kPath := filepath.Join(dir, prefix+".key")
		os.WriteFile(cPath, certPEM, 0o600)
		os.WriteFile(kPath, keyPEM, 0o600)
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return cPath, kPath, pair
	}

	srvCert, srvKey, _ := writeKeyCert("server", true)
	_, _, cliPair := writeKeyCert("client", false)

	usersPath, seed := makeInitialUsersFile(t)
	var secret [32]byte
	rand.Read(secret[:])
	srv, err := transport.NewServer(transport.ServerConfig{
		Accounts:      AccountsFromUsers([]config.NamedUser{seed}),
		DialectSecret: secret,
		Epoch:         "mtls-test",
		Listen:        "127.0.0.1:0",
		NoShield:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Serve()

	svc, err := New(Config{
		AdminListen:   "127.0.0.1:0",
		Token:         "mtls-token",
		TLSCert:       srvCert,
		TLSKey:        srvKey,
		TLSClientCA:   caFile,
		SubListen:     "127.0.0.1:0",
		SubPublicAddr: srv.Addr().String(),
		ServerListen:  srv.Addr().String(),
		Epoch:         "mtls-test",
		NoShield:      true,
		DialectSecret: secret,
		UsersFile:     usersPath,
		Backend:       srv,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Start(); err != nil {
		t.Fatal(err)
	}
	defer svc.Shutdown(context.Background())

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	// Client WITHOUT client certificate must fail mTLS handshake.
	noCertClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: caPool}}}
	req, _ := http.NewRequest(http.MethodGet, "https://"+svc.AdminAddr().String()+"/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer mtls-token")
	if resp, err := noCertClient.Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("mTLS server accepted client without certificate")
	}

	// Client WITH valid client cert + Bearer token succeeds.
	mtlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{cliPair},
	}}}
	resp, err := mtlsClient.Do(req)
	if err != nil {
		t.Fatalf("mTLS request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS status = %d, want 200", resp.StatusCode)
	}

	// Dedicated SubListen serves /sub/{token} and rejects /api/v1/status with 404.
	subOK, err := http.Get("http://" + svc.SubAddr().String() + "/sub/" + seed.SubToken)
	if err != nil {
		t.Fatal(err)
	}
	subOK.Body.Close()
	if subOK.StatusCode != http.StatusOK {
		t.Fatalf("dedicated sub listener /sub status = %d, want 200", subOK.StatusCode)
	}
	subAdmin, err := http.Get("http://" + svc.SubAddr().String() + "/api/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	subAdmin.Body.Close()
	if subAdmin.StatusCode != http.StatusNotFound {
		t.Fatalf("dedicated sub listener exposed /api/v1/status: %d", subAdmin.StatusCode)
	}
}
