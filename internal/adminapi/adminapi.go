// Package adminapi provides the authenticated HTTP/HTTPS management API
// (/api/v1/*) and subscription feed provider (/sub/{token}) for protom-server.
package adminapi

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dracula-q/protoM/internal/config"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/transport"
)

const (
	maxRequestBodyBytes = 64 << 10 // 64 KiB
	defaultSubInterval  = 24       // hours
)

// ServerBackend is the subset of transport.Server used by the Admin API.
type ServerBackend interface {
	MetricsSnapshot() transport.ServerMetricsSnapshot
	ReplaceAccounts(accounts []transport.UserAccount)
	KickUserID(id [8]byte) int
	ResetUserTraffic(id [8]byte) bool
}

// Config configures the Admin API and/or subscription HTTP listeners.
type Config struct {
	AdminListen      string
	Token            string
	TLSCert          string
	TLSKey           string
	TLSClientCA      string
	SubListen        string
	SubPublicAddr    string
	SubTitle         string
	SubIntervalHours int

	ServerListen  string
	Epoch         string
	EpochDays     int
	NoShield      bool
	DialectSecret [32]byte
	UsersFile     string
	Version       string

	Backend ServerBackend
}

// Service manages the Admin API and Subscription Provider HTTP servers.
type Service struct {
	cfg Config

	mu    sync.Mutex
	users []config.NamedUser

	adminLn  net.Listener
	adminSrv *http.Server
	subLn    net.Listener
	subSrv   *http.Server
}

// IsLoopbackAddr reports whether addr binds exclusively to a loopback interface
// (127.0.0.0/8, ::1, or localhost).
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

// ValidateStaticConfig validates Admin API and subscription settings without
// requiring a live ServerBackend (used by -test-config).
func ValidateStaticConfig(cfg Config) error {
	if cfg.UsersFile == "" {
		return errors.New("adminapi: users_file is required")
	}
	if cfg.AdminListen == "" && cfg.SubListen == "" {
		return errors.New("adminapi: at least one of admin_listen or sub_listen must be set")
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return errors.New("adminapi: admin_tls_cert and admin_tls_key must be set together")
	}
	if cfg.TLSClientCA != "" && cfg.TLSCert == "" {
		return errors.New("adminapi: admin_tls_client_ca requires admin_tls_cert and admin_tls_key")
	}
	if cfg.AdminListen != "" {
		if strings.TrimSpace(cfg.Token) == "" {
			return errors.New("adminapi: admin_token or admin_token_file is required when admin_listen is enabled")
		}
		if !IsLoopbackAddr(cfg.AdminListen) && cfg.TLSCert == "" {
			return errors.New("adminapi: refusing to listen on non-loopback address without TLS (set admin_tls_cert and admin_tls_key, or bind to 127.0.0.1)")
		}
		if cfg.TLSCert != "" {
			if _, err := buildTLSConfig(cfg.TLSCert, cfg.TLSKey, cfg.TLSClientCA); err != nil {
				return err
			}
		}
	}
	if cfg.SubListen != "" && !IsLoopbackAddr(cfg.SubListen) {
		if cfg.TLSCert == "" || cfg.TLSKey == "" {
			return errors.New("adminapi: non-loopback sub_listen requires admin_tls_cert and admin_tls_key; use loopback behind a TLS proxy")
		}
		if _, err := buildTLSConfig(cfg.TLSCert, cfg.TLSKey, ""); err != nil {
			return err
		}
	}
	if cfg.SubPublicAddr != "" {
		if _, _, _, err := config.LinkAddress(cfg.SubPublicAddr, cfg.ServerListen); err != nil {
			return fmt.Errorf("adminapi: sub_public_addr: %w", err)
		}
	}
	return nil
}

// ValidateConfig checks security safeguards and configuration consistency
// before opening any sockets.
func ValidateConfig(cfg Config) error {
	if cfg.Backend == nil {
		return errors.New("adminapi: backend is required")
	}
	return ValidateStaticConfig(cfg)
}

// New validates cfg and loads the initial users list from cfg.UsersFile.
func New(cfg Config) (*Service, error) {
	if err := ValidateConfig(cfg); err != nil {
		return nil, err
	}
	if cfg.Version == "" {
		cfg.Version = transport.Version
	}
	if cfg.SubIntervalHours <= 0 {
		cfg.SubIntervalHours = defaultSubInterval
	}
	users, err := config.LoadNamedUsers(cfg.UsersFile)
	if err != nil {
		return nil, fmt.Errorf("adminapi: loading users: %w", err)
	}
	return &Service{
		cfg:   cfg,
		users: users,
	}, nil
}

// AccountsFromUsers converts config.NamedUser entries to transport.UserAccount entries.
func AccountsFromUsers(users []config.NamedUser) []transport.UserAccount {
	out := make([]transport.UserAccount, len(users))
	for i, u := range users {
		out[i] = transport.UserAccount{
			Name:          u.Name,
			Keys:          u.Keys,
			Enabled:       u.IsEnabled(),
			QuotaBytes:    u.QuotaBytes,
			ExpireUnix:    u.ExpireUnix,
			UploadBytes:   u.UploadBytes,
			DownloadBytes: u.DownloadBytes,
		}
	}
	return out
}

// ReloadFromDisk reloads users from cfg.UsersFile (e.g. on SIGHUP), updates
// the service's in-memory user list, and applies them to the live backend
// while holding s.mu so concurrent Admin API mutations cannot be overwritten.
func (s *Service) ReloadFromDisk() ([]transport.UserAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := config.LoadNamedUsers(s.cfg.UsersFile)
	if err != nil {
		return nil, err
	}
	accounts := AccountsFromUsers(users)
	s.users = users
	s.cfg.Backend.ReplaceAccounts(accounts)
	return accounts, nil
}

// FlushTraffic persists live upload/download counters to cfg.UsersFile if any
// user's traffic increased since the last save. Uses locked read-modify-write
// so external CLI edits are preserved and failed writes are retried later.
func (s *Service) FlushTraffic() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return PersistTraffic(s.cfg.UsersFile, s.cfg.Backend.MetricsSnapshot())
}

// PersistTraffic merges counters into the latest disk contents without
// implicitly reloading external account edits before SIGHUP.
func PersistTraffic(path string, snap transport.ServerMetricsSnapshot) error {
	_, err := config.UpdateNamedUsers(path, func(disk []config.NamedUser) ([]config.NamedUser, bool, error) {
		merged, changed := mergeLiveTraffic(disk, snap)
		return merged, changed, nil
	})
	return err
}

// AdminHandler returns the HTTP handler for the Admin API (and /sub/{token}
// when SubListen is empty).
func (s *Service) AdminHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if s.cfg.SubListen == "" && strings.HasPrefix(r.URL.Path, "/sub/") {
			s.handleSubscription(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/") {
			if !s.authorize(r) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
			s.routeAdmin(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

// SubHandler returns the HTTP handler serving only /sub/{token}.
func (s *Service) SubHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if strings.HasPrefix(r.URL.Path, "/sub/") {
			s.handleSubscription(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

// Start binds and starts the configured HTTP/HTTPS listeners.
func (s *Service) Start() error {
	if s.cfg.AdminListen != "" {
		tlsCfg, err := buildTLSConfig(s.cfg.TLSCert, s.cfg.TLSKey, s.cfg.TLSClientCA)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", s.cfg.AdminListen)
		if err != nil {
			return fmt.Errorf("adminapi: listen %s: %w", s.cfg.AdminListen, err)
		}
		if tlsCfg != nil {
			ln = tls.NewListener(ln, tlsCfg)
		}
		srv := newHTTPServer(ln.Addr().String(), s.AdminHandler())
		srv.TLSConfig = tlsCfg
		s.adminLn = ln
		s.adminSrv = srv
		go func() { _ = srv.Serve(ln) }()
	}

	if s.cfg.SubListen != "" {
		// The separate subscription listener uses server TLS without admin mTLS.
		var subTLS *tls.Config
		if !IsLoopbackAddr(s.cfg.SubListen) {
			var err error
			subTLS, err = buildTLSConfig(s.cfg.TLSCert, s.cfg.TLSKey, "")
			if err != nil {
				_ = s.Close()
				return err
			}
		}
		ln, err := net.Listen("tcp", s.cfg.SubListen)
		if err != nil {
			if s.adminSrv != nil {
				_ = s.adminSrv.Close()
			}
			return fmt.Errorf("adminapi: sub listen %s: %w", s.cfg.SubListen, err)
		}
		srv := newHTTPServer(ln.Addr().String(), s.SubHandler())
		if subTLS != nil {
			ln = tls.NewListener(ln, subTLS)
			srv.TLSConfig = subTLS
		}
		s.subLn = ln
		s.subSrv = srv
		go func() { _ = srv.Serve(ln) }()
	}
	return nil
}

// AdminAddr returns the bound Admin API listener address, or nil if disabled.
func (s *Service) AdminAddr() net.Addr {
	if s.adminLn == nil {
		return nil
	}
	return s.adminLn.Addr()
}

// SubAddr returns the bound dedicated subscription listener address, or nil if disabled.
func (s *Service) SubAddr() net.Addr {
	if s.subLn == nil {
		return nil
	}
	return s.subLn.Addr()
}

// Shutdown gracefully stops all listeners started by Start.
func (s *Service) Shutdown(ctx context.Context) error {
	var firstErr error
	if s.adminSrv != nil {
		if err := s.adminSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.subSrv != nil {
		if err := s.subSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Close immediately closes all listeners started by Start.
func (s *Service) Close() error {
	var firstErr error
	if s.adminSrv != nil {
		if err := s.adminSrv.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.subSrv != nil {
		if err := s.subSrv.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func buildTLSConfig(certPath, keyPath, clientCAPath string) (*tls.Config, error) {
	if certPath == "" && keyPath == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("adminapi: loading TLS keypair: %w", err)
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if clientCAPath != "" {
		pemData, err := os.ReadFile(clientCAPath)
		if err != nil {
			return nil, fmt.Errorf("adminapi: reading admin_tls_client_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, errors.New("adminapi: admin_tls_client_ca contains no valid PEM certificates")
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tlsCfg, nil
}

func (s *Service) authorize(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	scheme, tok, ok := strings.Cut(auth, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	expected := []byte(s.cfg.Token)
	got := []byte(tok)
	if len(expected) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(got, expected) == 1
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(append(data, '\n'))
}

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func parseAdminUserSegment(raw string) (string, bool) {
	if raw == "" || strings.Contains(raw, "/") {
		return "", false
	}
	name, err := url.PathUnescape(raw)
	if err != nil || name == "" {
		return "", false
	}
	return name, true
}

func (s *Service) routeAdmin(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/api/v1/status":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		s.handleStatus(w, r)
	case path == "/api/v1/users":
		switch r.Method {
		case http.MethodGet:
			s.handleListUsers(w, r)
		case http.MethodPost:
			s.handleCreateUser(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	case strings.HasPrefix(path, "/api/v1/users/"):
		rawRest := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v1/users/")
		if strings.HasSuffix(rawRest, "/rotate-sub") {
			name, ok := parseAdminUserSegment(strings.TrimSuffix(rawRest, "/rotate-sub"))
			if !ok {
				http.NotFound(w, r)
				return
			}
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
				return
			}
			s.handleRotateSub(w, r, name)
			return
		}
		name, ok := parseAdminUserSegment(rawRest)
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodPatch:
			s.handlePatchUser(w, r, name)
		case http.MethodDelete:
			s.handleDeleteUser(w, r, name)
		default:
			w.Header().Set("Allow", "PATCH, DELETE")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	default:
		http.NotFound(w, r)
	}
}

type statusResponse struct {
	Version        string  `json:"version"`
	UptimeSeconds  float64 `json:"uptime_seconds"`
	ActiveSessions int     `json:"active_sessions"`
	ActiveStreams  int     `json:"active_streams"`
	PendingConns   int     `json:"pending_conns"`
	UDPSessions    int     `json:"udp_sessions"`
	TotalTXBytes   int64   `json:"total_tx_bytes"`
	TotalRXBytes   int64   `json:"total_rx_bytes"`
	UserCount      int     `json:"user_count"`
}

func (s *Service) handleStatus(w http.ResponseWriter, _ *http.Request) {
	snap := s.cfg.Backend.MetricsSnapshot()
	s.mu.Lock()
	userCount := len(s.users)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, statusResponse{
		Version:        s.cfg.Version,
		UptimeSeconds:  snap.UptimeSeconds,
		ActiveSessions: snap.ActiveSessions,
		ActiveStreams:  snap.ActiveStreams,
		PendingConns:   snap.Pending,
		UDPSessions:    snap.UDPSessions,
		TotalTXBytes:   snap.BytesTX,
		TotalRXBytes:   snap.BytesRX,
		UserCount:      userCount,
	})
}

// UserView is the public JSON representation of a user (never includes PSK).
type UserView struct {
	Name           string `json:"name"`
	ID             string `json:"id"`
	Enabled        bool   `json:"enabled"`
	QuotaBytes     int64  `json:"quota_bytes"`
	ExpireUnix     int64  `json:"expire_unix"`
	UploadBytes    int64  `json:"upload_bytes"`
	DownloadBytes  int64  `json:"download_bytes"`
	ActiveSessions int64  `json:"active_sessions"`
	SubPath        string `json:"sub_path"`
}

func (s *Service) handleListUsers(w http.ResponseWriter, _ *http.Request) {
	snap := s.cfg.Backend.MetricsSnapshot()
	liveByID := make(map[[8]byte]transport.UserMetricsSnapshot, len(snap.Users))
	for _, u := range snap.Users {
		liveByID[u.ID] = u
	}

	s.mu.Lock()
	views := make([]UserView, 0, len(s.users))
	for _, u := range s.users {
		views = append(views, buildUserView(u, liveByID[u.Keys.ID]))
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"users": views})
}

func buildUserView(u config.NamedUser, live transport.UserMetricsSnapshot) UserView {
	up := u.UploadBytes
	down := u.DownloadBytes
	if live.ID == u.Keys.ID {
		up = live.UploadBytes
		down = live.DownloadBytes
	}
	subPath := ""
	if u.SubToken != "" {
		subPath = "/sub/" + u.SubToken
	}
	return UserView{
		Name:           u.Name,
		ID:             hex.EncodeToString(u.Keys.ID[:]),
		Enabled:        u.IsEnabled(),
		QuotaBytes:     u.QuotaBytes,
		ExpireUnix:     u.ExpireUnix,
		UploadBytes:    up,
		DownloadBytes:  down,
		ActiveSessions: live.ActiveSessions,
		SubPath:        subPath,
	}
}

type createUserRequest struct {
	Name       string `json:"name"`
	QuotaBytes int64  `json:"quota_bytes"`
	ExpireUnix int64  `json:"expire_unix"`
	Enabled    *bool  `json:"enabled"`
}

type createUserResponse struct {
	Name            string `json:"name"`
	ID              string `json:"id"`
	Enabled         bool   `json:"enabled"`
	QuotaBytes      int64  `json:"quota_bytes"`
	ExpireUnix      int64  `json:"expire_unix"`
	Link            string `json:"link,omitempty"`
	SubscriptionURL string `json:"subscription_url"`
	SubPath         string `json:"sub_path"`
}

func (s *Service) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req createUserRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := config.ValidateUserName(req.Name); err != nil || strings.Contains(req.Name, "/") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user name"})
		return
	}
	if req.QuotaBytes < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "quota_bytes must not be negative"})
		return
	}
	if req.ExpireUnix < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expire_unix must not be negative"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if slices.ContainsFunc(s.users, func(u config.NamedUser) bool { return u.Name == req.Name }) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "user already exists"})
		return
	}

	var keys handshake.User
	for range 8 {
		_, _ = rand.Read(keys.ID[:])
		if !slices.ContainsFunc(s.users, func(u config.NamedUser) bool { return u.Keys.ID == keys.ID }) {
			break
		}
	}
	_, _ = rand.Read(keys.PSK[:])
	snap := s.cfg.Backend.MetricsSnapshot()
	var newUser config.NamedUser
	disabled := req.Enabled != nil && !*req.Enabled
	saved, err := config.UpdateNamedUsers(s.cfg.UsersFile, func(disk []config.NamedUser) ([]config.NamedUser, bool, error) {
		if slices.ContainsFunc(disk, func(u config.NamedUser) bool { return u.Name == req.Name }) {
			return nil, false, errUserExists
		}
		if slices.ContainsFunc(disk, func(u config.NamedUser) bool { return u.Keys.ID == keys.ID }) {
			return nil, false, errDupUserID
		}
		tok, terr := generateUniqueSubToken(disk)
		if terr != nil {
			return nil, false, terr
		}
		merged, _ := mergeLiveTraffic(disk, snap)
		newUser = config.NamedUser{
			Name:       req.Name,
			Keys:       keys,
			Disabled:   disabled,
			QuotaBytes: req.QuotaBytes,
			ExpireUnix: req.ExpireUnix,
			SubToken:   tok,
		}
		return append(merged, newUser), true, nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errUserExists):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "user already exists"})
		case errors.Is(err, errDupUserID):
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "duplicate user id generated, retry"})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist users file"})
		}
		return
	}
	subTok := newUser.SubToken
	s.users = saved
	s.cfg.Backend.ReplaceAccounts(AccountsFromUsers(s.users))

	linkStr := ""
	if s.cfg.SubPublicAddr != "" {
		if l, err := s.buildUserLink(newUser); err == nil {
			linkStr = l.String()
		}
	}
	subPath := "/sub/" + subTok
	writeJSON(w, http.StatusCreated, createUserResponse{
		Name:            newUser.Name,
		ID:              hex.EncodeToString(newUser.Keys.ID[:]),
		Enabled:         newUser.IsEnabled(),
		QuotaBytes:      newUser.QuotaBytes,
		ExpireUnix:      newUser.ExpireUnix,
		Link:            linkStr,
		SubscriptionURL: subPath,
		SubPath:         subPath,
	})
}

type patchUserRequest struct {
	Enabled      *bool  `json:"enabled"`
	QuotaBytes   *int64 `json:"quota_bytes"`
	ExpireUnix   *int64 `json:"expire_unix"`
	ResetTraffic bool   `json:"reset_traffic"`
}

func (s *Service) handlePatchUser(w http.ResponseWriter, r *http.Request, name string) {
	var req patchUserRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.QuotaBytes != nil && *req.QuotaBytes < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "quota_bytes must not be negative"})
		return
	}
	if req.ExpireUnix != nil && *req.ExpireUnix < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expire_unix must not be negative"})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	snapBefore := s.cfg.Backend.MetricsSnapshot()
	var u config.NamedUser
	saved, err := config.UpdateNamedUsers(s.cfg.UsersFile, func(disk []config.NamedUser) ([]config.NamedUser, bool, error) {
		idx := slices.IndexFunc(disk, func(cur config.NamedUser) bool { return cur.Name == name })
		if idx < 0 {
			return nil, false, errUserNotFound
		}
		updated, _ := mergeLiveTraffic(disk, snapBefore)
		u = updated[idx]
		if req.Enabled != nil {
			u.Disabled = !*req.Enabled
		}
		if req.QuotaBytes != nil {
			u.QuotaBytes = *req.QuotaBytes
		}
		if req.ExpireUnix != nil {
			u.ExpireUnix = *req.ExpireUnix
		}
		if req.ResetTraffic {
			u.UploadBytes = 0
			u.DownloadBytes = 0
		}
		updated[idx] = u
		return updated, true, nil
	})
	if err != nil {
		if errors.Is(err, errUserNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist users file"})
		return
	}
	s.users = saved
	if req.ResetTraffic {
		s.cfg.Backend.ResetUserTraffic(u.Keys.ID)
	}
	s.cfg.Backend.ReplaceAccounts(AccountsFromUsers(s.users))
	if req.Enabled != nil && !*req.Enabled {
		s.cfg.Backend.KickUserID(u.Keys.ID)
	}

	snap := s.cfg.Backend.MetricsSnapshot()
	var live transport.UserMetricsSnapshot
	for _, lu := range snap.Users {
		if lu.ID == u.Keys.ID {
			live = lu
			break
		}
	}
	writeJSON(w, http.StatusOK, buildUserView(u, live))
}

func (s *Service) handleDeleteUser(w http.ResponseWriter, _ *http.Request, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snapBefore := s.cfg.Backend.MetricsSnapshot()
	var targetID [8]byte
	saved, err := config.UpdateNamedUsers(s.cfg.UsersFile, func(disk []config.NamedUser) ([]config.NamedUser, bool, error) {
		idx := slices.IndexFunc(disk, func(u config.NamedUser) bool { return u.Name == name })
		if idx < 0 {
			return nil, false, errUserNotFound
		}
		targetID = disk[idx].Keys.ID
		updated, _ := mergeLiveTraffic(disk, snapBefore)
		updated = slices.Delete(updated, idx, idx+1)
		return updated, true, nil
	})
	if err != nil {
		if errors.Is(err, errUserNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist users file"})
		return
	}
	s.users = saved
	s.cfg.Backend.ReplaceAccounts(AccountsFromUsers(s.users))
	s.cfg.Backend.KickUserID(targetID)

	writeJSON(w, http.StatusOK, map[string]string{"deleted": name})
}

func (s *Service) handleRotateSub(w http.ResponseWriter, _ *http.Request, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snapBefore := s.cfg.Backend.MetricsSnapshot()
	var newTok string
	saved, err := config.UpdateNamedUsers(s.cfg.UsersFile, func(disk []config.NamedUser) ([]config.NamedUser, bool, error) {
		idx := slices.IndexFunc(disk, func(u config.NamedUser) bool { return u.Name == name })
		if idx < 0 {
			return nil, false, errUserNotFound
		}
		tok, terr := generateUniqueSubToken(disk)
		if terr != nil {
			return nil, false, terr
		}
		newTok = tok
		updated, _ := mergeLiveTraffic(disk, snapBefore)
		updated[idx].SubToken = newTok
		return updated, true, nil
	})
	if err != nil {
		if errors.Is(err, errUserNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist users file"})
		return
	}
	s.users = saved
	subPath := "/sub/" + newTok
	writeJSON(w, http.StatusOK, map[string]string{
		"name":             name,
		"subscription_url": subPath,
		"sub_path":         subPath,
	})
}

func (s *Service) handleSubscription(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/sub/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	if s.cfg.SubPublicAddr == "" {
		http.Error(w, "subscription public address is not configured", http.StatusServiceUnavailable)
		return
	}

	// Constant-time lookup across all users without early exit.
	s.mu.Lock()
	var matched config.NamedUser
	var found bool
	tokBytes := []byte(token)
	for _, u := range s.users {
		if u.SubToken == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(u.SubToken), tokBytes) == 1 {
			matched = u
			found = true
		}
	}
	s.mu.Unlock()

	if !found || matched.Disabled {
		http.NotFound(w, r)
		return
	}

	link, err := s.buildUserLink(matched)
	if err != nil {
		http.Error(w, "subscription unavailable", http.StatusInternalServerError)
		return
	}

	up := matched.UploadBytes
	down := matched.DownloadBytes
	snap := s.cfg.Backend.MetricsSnapshot()
	for _, lu := range snap.Users {
		if lu.ID == matched.Keys.ID {
			up = lu.UploadBytes
			down = lu.DownloadBytes
			break
		}
	}

	title := s.subscriptionTitle()
	if title != "" {
		w.Header().Set("Profile-Title", encodeProfileTitle(title))
	}
	w.Header().Set("Profile-Update-Interval", strconv.Itoa(s.cfg.SubIntervalHours))
	w.Header().Set("Subscription-Userinfo", fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", up, down, matched.QuotaBytes, matched.ExpireUnix))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")

	rawLine := link.String() + "\n"
	var body []byte
	if r.URL.Query().Get("raw") == "1" {
		body = []byte(rawLine)
	} else {
		body = []byte(base64.StdEncoding.EncodeToString([]byte(rawLine)))
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func (s *Service) subscriptionTitle() string {
	if t := strings.TrimSpace(s.cfg.SubTitle); t != "" {
		return t
	}
	if host, _, err := net.SplitHostPort(s.cfg.SubPublicAddr); err == nil && host != "" {
		return host
	}
	return strings.Trim(strings.TrimSpace(s.cfg.SubPublicAddr), "[]")
}

func encodeProfileTitle(title string) string {
	for i := 0; i < len(title); i++ {
		if title[i] < 0x20 || title[i] >= 0x7f {
			return "base64:" + base64.StdEncoding.EncodeToString([]byte(title))
		}
	}
	return title
}

func (s *Service) buildUserLink(u config.NamedUser) (config.Link, error) {
	server, lo, hi, err := config.LinkAddress(s.cfg.SubPublicAddr, s.cfg.ServerListen)
	if err != nil {
		return config.Link{}, err
	}
	return config.Link{
		Name:          s.subscriptionTitle(),
		Server:        server,
		PortLow:       lo,
		PortHigh:      hi,
		Epoch:         s.cfg.Epoch,
		UserID:        u.Keys.ID,
		PSK:           u.Keys.PSK,
		DialectSecret: s.cfg.DialectSecret,
		EpochDays:     s.cfg.EpochDays,
		NoShield:      s.cfg.NoShield,
	}, nil
}

func (s *Service) generateUniqueSubTokenLocked() (string, error) {
	for range 8 {
		tok, err := config.GenerateSubToken()
		if err != nil {
			return "", err
		}
		if !slices.ContainsFunc(s.users, func(u config.NamedUser) bool { return u.SubToken == tok }) {
			return tok, nil
		}
	}
	return "", errors.New("failed to generate unique sub_token")
}

var (
	errUserNotFound = errors.New("adminapi: user not found")
	errUserExists   = errors.New("adminapi: user already exists")
	errDupUserID    = errors.New("adminapi: duplicate user id")
)

func generateUniqueSubToken(users []config.NamedUser) (string, error) {
	for range 8 {
		var raw [24]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		tok := hex.EncodeToString(raw[:])
		if !slices.ContainsFunc(users, func(u config.NamedUser) bool { return u.SubToken == tok }) {
			return tok, nil
		}
	}
	return "", errors.New("failed to generate unique sub_token")
}

// mergeLiveTraffic returns a cloned user slice with live server counters merged
// in, without mutating the input slice.
func mergeLiveTraffic(users []config.NamedUser, snap transport.ServerMetricsSnapshot) ([]config.NamedUser, bool) {
	liveByID := make(map[[8]byte]transport.UserMetricsSnapshot, len(snap.Users))
	for _, lu := range snap.Users {
		liveByID[lu.ID] = lu
	}
	out := slices.Clone(users)
	changed := false
	for i := range out {
		if lu, ok := liveByID[out[i].Keys.ID]; ok {
			if out[i].UploadBytes != lu.UploadBytes || out[i].DownloadBytes != lu.DownloadBytes {
				out[i].UploadBytes = lu.UploadBytes
				out[i].DownloadBytes = lu.DownloadBytes
				changed = true
			}
		}
	}
	return out, changed
}
