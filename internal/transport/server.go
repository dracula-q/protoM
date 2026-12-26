// Package transport drives protoM over TCP: the server side (accept,
// handshake, stranger handling, stream serving) and the client side (a
// small connection pool that spreads streams across connections and
// rotates them).
//
// Stranger handling is uniform by construction: any connection whose
// first flight does not authenticate (garbage, wrong PSK, replay, stale
// timestamp, version mismatch) gets the same treatment, identically for
// every failure cause. The server sends nothing and keeps reading and
// discarding, with no byte limit, until the peer closes or until a timeout
// sampled per connection, and then closes with a FIN. A prober therefore
// measures neither a byte threshold nor a constant time.
package transport

import (
	"container/list"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/dracula-q/protoM/internal/dialect"
	"github.com/dracula-q/protoM/internal/egress"
	"github.com/dracula-q/protoM/internal/exitpolicy"
	"github.com/dracula-q/protoM/internal/handshake"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/netx"
	"github.com/dracula-q/protoM/internal/routeinfo"
	"github.com/dracula-q/protoM/internal/udp"
)

const (
	// readChunk is the size of the server's read buffer per connection.
	readChunk = 4096

	// defaultMaxPending caps unauthenticated connections.
	defaultMaxPending = 1024

	// closeGraceMin/Max bound how long the server keeps discarding input
	// after its FIN, so that closing with unread data does not send a RST.
	closeGraceMin = time.Second
	closeGraceMax = 3 * time.Second

	flightWriteTimeout = 15 * time.Second
)

// Version is the protoM release.
const Version = "1.0"

// UserAccount configures a user's keys and live accounting/quota policy.
type UserAccount struct {
	Name          string
	Keys          handshake.User
	Enabled       bool
	QuotaBytes    int64 // 0 = unlimited (upload + download)
	ExpireUnix    int64 // 0 = never
	UploadBytes   int64 // initial upload bytes (client to server / server RX)
	DownloadBytes int64 // initial download bytes (server to client / server TX)
}

// ServerConfig configures a protoM TCP server.
type ServerConfig struct {
	Users          []handshake.User
	Accounts       []UserAccount // optional extended accounts; when non-empty takes precedence over Users
	DialectSecret  [32]byte
	Epoch          string
	Listen         string // host:port or host:low-high
	MaxConns       int    // concurrent authenticated connections, default 256
	MaxPending     int    // concurrent unauthenticated connections, default 1024
	ReplayFile     string // replay cache file; empty keeps it in memory only
	UDPListen      string // UDP host:port or host:low-high; empty disables it
	EpochDays      int    // change the dialect by itself every this many days; 0 = never
	NoShield       bool   // open connections with plain noise, see dialect.WithoutShield
	AllowPrivate   bool   // let users reach this server's loopback and private networks
	OutboundSOCKS5 string // optional upstream SOCKS5 proxy for TCP+UDP egress (host:port or socks5://[user:pass@]host:port)
	Egress         *egress.Config
	DialTimeout    time.Duration
	RotBytes       int // rotation overrides; 0 = dialect-derived
	RotSec         int
	RotStreams     int
	IdleJunkSec    int
	GoAwayGraceSec int

	// StrangerMin and StrangerMax override the dialect's bounds on how long
	// an unauthenticated connection is kept open; zero = dialect-derived.
	StrangerMin time.Duration
	StrangerMax time.Duration
}

type serverState uint8

const (
	stateRunning serverState = iota
	stateDraining
	stateClosed
)

// Server accepts protoM connections.
//
// Lock order: Server.mu must not be held while calling into mux.Conn,
// replayCache, udp.Server, or blocking socket I/O (collect targets under mu,
// release mu, then close/revoke).
type Server struct {
	cfg       ServerConfig
	d         *dialect.Dialect // the dialect in force at start
	src       *dialectSource
	policy    *exitpolicy.Policy
	routes    *egress.Router
	lns       []net.Listener // one per port of the range
	replay    *replayCache
	udp       *udp.Server
	startedAt time.Time

	mu         sync.Mutex
	state      serverState
	closedCh   chan struct{}
	conns      map[*serverConn]struct{}
	pending    *list.List // unauthenticated connections, oldest first
	nConns     int        // authenticated connections
	userStates map[[8]byte]*userState
	userOrder  [][8]byte
	userMap    atomic.Pointer[map[[8]byte]*userState]

	accepts            atomic.Int64
	handshakesOK       atomic.Int64
	handshakesFailed   atomic.Int64
	handshakesRejected atomic.Int64
	bytesTX            atomic.Int64
	bytesRX            atomic.Int64
	udpPacketsTX       atomic.Int64
	udpPacketsRX       atomic.Int64
}

type userState struct {
	routes        *egress.Router
	name          string
	keys          handshake.User
	enabled       atomic.Bool
	quotaBytes    atomic.Int64
	expireUnix    atomic.Int64
	uploadBytes   atomic.Int64
	downloadBytes atomic.Int64
	activeSess    atomic.Int64
}

func (u *userState) label() string {
	if u.name != "" {
		return u.name
	}
	return hex.EncodeToString(u.keys.ID[:])
}

type serverConn struct {
	c         net.Conn
	sess      *mux.Conn
	pendEl    *list.Element // nil once authenticated or evicted
	evicted   atomic.Bool
	admitted  bool
	user      handshake.User
	userState *userState
	revoked   bool
}

// NewServer derives the dialect and prepares the listener state.
func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.Users) == 0 && len(cfg.Accounts) == 0 {
		return nil, errors.New("transport: no users configured")
	}
	seenIDs := make(map[[8]byte]bool, max(len(cfg.Users), len(cfg.Accounts)))
	if len(cfg.Accounts) > 0 {
		for _, acc := range cfg.Accounts {
			if seenIDs[acc.Keys.ID] {
				return nil, errors.New("transport: duplicate user id")
			}
			seenIDs[acc.Keys.ID] = true
		}
	} else {
		for _, u := range cfg.Users {
			if seenIDs[u.ID] {
				return nil, errors.New("transport: duplicate user id")
			}
			seenIDs[u.ID] = true
		}
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 256
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = defaultMaxPending
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	routes, err := egress.Compile(cfg.Egress, cfg.OutboundSOCKS5)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", err)
	}
	replay, err := newReplayCache(replayMaxEntries, cfg.ReplayFile)
	if err != nil {
		return nil, err
	}
	src := newDialectSource(cfg.DialectSecret, cfg.Epoch, cfg.EpochDays, cfg.NoShield)

	accounts := cfg.Accounts
	if len(accounts) == 0 {
		accounts = make([]UserAccount, len(cfg.Users))
		for i, u := range cfg.Users {
			accounts[i] = UserAccount{Keys: u, Enabled: true}
		}
	}
	users := make([]handshake.User, len(accounts))
	userStates := make(map[[8]byte]*userState, len(accounts))
	userOrder := make([][8]byte, 0, len(accounts))
	for i, acc := range accounts {
		users[i] = acc.Keys
		us := &userState{name: acc.Name, keys: acc.Keys, routes: routes.ForUser()}
		us.enabled.Store(acc.Enabled)
		us.quotaBytes.Store(acc.QuotaBytes)
		us.expireUnix.Store(acc.ExpireUnix)
		us.uploadBytes.Store(acc.UploadBytes)
		us.downloadBytes.Store(acc.DownloadBytes)
		userStates[acc.Keys.ID] = us
		userOrder = append(userOrder, acc.Keys.ID)
	}
	cfg.Users = users
	cfg.Accounts = nil

	srv := &Server{
		cfg:        cfg,
		d:          src.current(time.Now()),
		src:        src,
		policy:     exitpolicy.New(cfg.AllowPrivate),
		routes:     routes,
		replay:     replay,
		startedAt:  time.Now(),
		closedCh:   make(chan struct{}),
		conns:      make(map[*serverConn]struct{}),
		pending:    list.New(),
		userStates: userStates,
		userOrder:  userOrder,
	}
	srv.publishUserMapLocked()
	return srv, nil
}

func (s *Server) publishUserMapLocked() {
	snap := make(map[[8]byte]*userState, len(s.userStates))
	for k, v := range s.userStates {
		snap[k] = v
	}
	s.userMap.Store(&snap)
}

func (s *Server) recordUDPTraffic(owner [8]byte, uploadBytes, downloadBytes, rxPkts, txPkts int64) bool {
	if uploadBytes > 0 {
		s.bytesRX.Add(uploadBytes)
	}
	if downloadBytes > 0 {
		s.bytesTX.Add(downloadBytes)
	}
	if rxPkts > 0 {
		s.udpPacketsRX.Add(rxPkts)
	}
	if txPkts > 0 {
		s.udpPacketsTX.Add(txPkts)
	}
	mp := s.userMap.Load()
	if mp == nil {
		return false
	}
	us := (*mp)[owner]
	if us == nil {
		return false
	}
	if uploadBytes > 0 {
		us.uploadBytes.Add(uploadBytes)
	}
	if downloadBytes > 0 {
		us.downloadBytes.Add(downloadBytes)
	}
	if !isUserAllowedLocked(us, time.Now().Unix()) {
		go s.KickUserID(owner)
		return false
	}
	return true
}

// Listen binds the configured address or port range. Close stops the server.
func (s *Server) Listen() error {
	host, lo, hi, err := netx.SplitPortRange(s.cfg.Listen)
	if err != nil {
		s.replay.Close()
		return err
	}
	closeAll := func() {
		for _, ln := range s.lns {
			ln.Close()
		}
		s.lns = nil
		s.replay.Close()
	}
	for port := lo; port <= hi; port++ {
		ln, err := net.Listen("tcp", netx.JoinPortRange(host, port, port))
		if err != nil {
			closeAll()
			return err
		}
		s.lns = append(s.lns, ln)
	}
	if s.cfg.UDPListen != "" {
		s.udp, err = udp.NewServer(udp.ServerConfig{
			Listen:    s.cfg.UDPListen,
			Policy:    s.policy,
			Routes:    s.routes,
			OnTraffic: s.recordUDPTraffic,
		})
		if err != nil {
			closeAll()
			return err
		}
	}
	return nil
}

// UDPPorts returns the bound UDP port range, or zeros if UDP is off.
func (s *Server) UDPPorts() (low, high uint16) {
	if s.udp == nil {
		return 0, 0
	}
	return s.udp.Ports()
}

// Addr returns the first bound address (after Listen), or nil if not listening.
func (s *Server) Addr() net.Addr {
	if len(s.lns) == 0 {
		return nil
	}
	return s.lns[0].Addr()
}

// Accepts reports how many TCP connections were accepted (diagnostics).
func (s *Server) Accepts() int64 { return s.accepts.Load() }

// ServerStatus is a snapshot of runtime counters for diagnostics.
type ServerStatus struct {
	Conns       int
	Pending     int
	UDPSessions int
	Users       int
	Accepts     int64
}

// Status returns a snapshot of the server's runtime counters.
func (s *Server) Status() ServerStatus {
	s.mu.Lock()
	st := ServerStatus{
		Conns:   s.nConns,
		Pending: s.pending.Len(),
		Users:   len(s.cfg.Users),
		Accepts: s.accepts.Load(),
	}
	udpSrv := s.udp
	s.mu.Unlock()
	if udpSrv != nil {
		st.UDPSessions = udpSrv.Sessions()
	}
	return st
}

// UserMetricsSnapshot is a point-in-time view of one user's runtime counters.
type UserMetricsSnapshot struct {
	Name           string
	Label          string
	ID             [8]byte
	Enabled        bool
	QuotaBytes     int64
	ExpireUnix     int64
	UploadBytes    int64
	DownloadBytes  int64
	ActiveSessions int64
}

// ServerMetricsSnapshot is a point-in-time view of all server metrics.
type ServerMetricsSnapshot struct {
	StartedAt          time.Time
	UptimeSeconds      float64
	ActiveSessions     int
	ActiveStreams      int
	Pending            int
	UDPSessions        int
	Accepts            int64
	HandshakesOK       int64
	HandshakesFailed   int64
	HandshakesRejected int64
	BytesTX            int64
	BytesRX            int64
	UDPPacketsTX       int64
	UDPPacketsRX       int64
	Users              []UserMetricsSnapshot
}

// MetricsSnapshot returns a consistent snapshot of server and per-user metrics
// without violating lock ordering (mux.Conn.Stats and udp.Server.Sessions are
// called outside Server.mu).
func (s *Server) MetricsSnapshot() ServerMetricsSnapshot {
	s.mu.Lock()
	snap := ServerMetricsSnapshot{
		StartedAt:          s.startedAt,
		UptimeSeconds:      time.Since(s.startedAt).Seconds(),
		ActiveSessions:     s.nConns,
		Pending:            s.pending.Len(),
		Accepts:            s.accepts.Load(),
		HandshakesOK:       s.handshakesOK.Load(),
		HandshakesFailed:   s.handshakesFailed.Load(),
		HandshakesRejected: s.handshakesRejected.Load(),
		BytesTX:            s.bytesTX.Load(),
		BytesRX:            s.bytesRX.Load(),
		UDPPacketsTX:       s.udpPacketsTX.Load(),
		UDPPacketsRX:       s.udpPacketsRX.Load(),
		Users:              make([]UserMetricsSnapshot, 0, len(s.userOrder)),
	}
	sessions := make([]*mux.Conn, 0, s.nConns)
	for sc := range s.conns {
		if sc.sess != nil {
			sessions = append(sessions, sc.sess)
		}
	}
	for _, id := range s.userOrder {
		us, ok := s.userStates[id]
		if !ok {
			continue
		}
		snap.Users = append(snap.Users, UserMetricsSnapshot{
			Name:           us.name,
			Label:          us.label(),
			ID:             us.keys.ID,
			Enabled:        us.enabled.Load(),
			QuotaBytes:     us.quotaBytes.Load(),
			ExpireUnix:     us.expireUnix.Load(),
			UploadBytes:    us.uploadBytes.Load(),
			DownloadBytes:  us.downloadBytes.Load(),
			ActiveSessions: us.activeSess.Load(),
		})
	}
	udpSrv := s.udp
	s.mu.Unlock()

	for _, mc := range sessions {
		snap.ActiveStreams += mc.Stats().Streams
	}
	if udpSrv != nil {
		snap.UDPSessions = udpSrv.Sessions()
	}
	return snap
}

// Serve accepts connections on every port until Close. Each connection is
// handled in its own goroutine.
func (s *Server) Serve() error {
	stopExpiry := make(chan struct{})
	expiryDone := make(chan struct{})
	go func() {
		defer close(expiryDone)
		s.expiryLoop(stopExpiry)
	}()
	defer func() {
		close(stopExpiry)
		<-expiryDone
	}()

	errs := make(chan error, len(s.lns))
	for _, ln := range s.lns {
		go func() { errs <- s.serveListener(ln) }()
	}
	var first error
	for range s.lns {
		if err := <-errs; err != nil && first == nil {
			first = err
			s.Close()
		}
	}
	return first
}

func (s *Server) expiryLoop(stop <-chan struct{}) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-s.closedCh:
			return
		case <-tick.C:
			s.enforceActivePolicies(time.Now().Unix())
		}
	}
}

func (s *Server) enforceActivePolicies(nowUnix int64) {
	s.mu.Lock()
	var revokedConns []net.Conn
	var revokedIDs [][8]byte
	seen := make(map[[8]byte]bool)
	for sc := range s.conns {
		if sc.admitted && !sc.revoked && !isUserAllowedLocked(sc.userState, nowUnix) {
			sc.revoked = true
			revokedConns = append(revokedConns, sc.c)
			if !seen[sc.user.ID] {
				seen[sc.user.ID] = true
				revokedIDs = append(revokedIDs, sc.user.ID)
			}
		}
	}
	for id, us := range s.userStates {
		if !seen[id] && !isUserAllowedLocked(us, nowUnix) {
			if exp := us.expireUnix.Load(); exp > 0 && nowUnix > exp {
				seen[id] = true
				revokedIDs = append(revokedIDs, id)
			}
		}
	}
	udpSrv := s.udp
	s.mu.Unlock()

	if udpSrv != nil {
		for _, id := range revokedIDs {
			udpSrv.RevokeUser(id)
		}
	}
	for _, c := range revokedConns {
		c.Close()
	}
}

func (s *Server) serveListener(ln net.Listener) error {
	for {
		conn, err := netx.Accept(ln)
		if err != nil {
			s.mu.Lock()
			stopping := s.state != stateRunning
			s.mu.Unlock()
			if stopping {
				return nil
			}
			return err
		}
		s.accepts.Add(1)
		sc := &serverConn{c: conn}
		// The deadline is set before the connection can be evicted, so an
		// eviction's earlier deadline is never overwritten.
		conn.SetReadDeadline(time.Now().Add(s.strangerWait()))
		s.mu.Lock()
		if s.state != stateRunning {
			s.mu.Unlock()
			conn.Close()
			return nil
		}
		s.conns[sc] = struct{}{}
		s.addPendingLocked(sc)
		s.mu.Unlock()

		go func() {
			defer s.forget(sc)
			s.serveConn(sc)
		}()
	}
}

// Shutdown stops accepting new connections, sends GOAWAY to active sessions,
// waits up to grace for them to drain, and then force-closes anything left.
// A concurrent Close aborts the wait immediately.
func (s *Server) Shutdown(grace time.Duration) error {
	if grace <= 0 {
		return s.Close()
	}
	s.mu.Lock()
	if s.state != stateRunning {
		s.mu.Unlock()
		<-s.closedCh
		return nil
	}
	s.state = stateDraining
	var sessions []*mux.Conn
	var pending []net.Conn
	for sc := range s.conns {
		if sc.sess != nil {
			sessions = append(sessions, sc.sess)
		} else {
			pending = append(pending, sc.c)
		}
	}
	s.mu.Unlock()

	for _, ln := range s.lns {
		ln.Close()
	}
	for _, c := range pending {
		c.Close()
	}
	for _, mc := range sessions {
		mc.GoAway(mux.GoAwayIdle)
	}
	deadline := time.NewTimer(grace)
	defer deadline.Stop()
	for _, mc := range sessions {
		select {
		case <-mc.Dying():
		case <-s.closedCh:
			return nil
		case <-deadline.C:
			return s.Close()
		}
	}
	return s.Close()
}

// Close stops accepting and tears down live connections.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.state == stateClosed {
		s.mu.Unlock()
		return nil
	}
	s.state = stateClosed
	close(s.closedCh)
	defer s.replay.Close()
	if s.udp != nil {
		defer s.udp.Close()
	}
	closers := make([]io.Closer, 0, len(s.conns))
	for sc := range s.conns {
		if sc.sess != nil {
			closers = append(closers, sc.sess)
		} else {
			closers = append(closers, sc.c)
		}
	}
	s.mu.Unlock()
	for _, ln := range s.lns {
		ln.Close()
	}
	for _, c := range closers {
		c.Close()
	}
	return nil
}

// ReplaceUsers applies a fully validated key list. Existing users keep their
// runtime accounting counters; removed users are disconnected and their UDP
// associations revoked immediately.
func (s *Server) ReplaceUsers(users []handshake.User) {
	s.mu.Lock()
	accounts := make([]UserAccount, len(users))
	for i, u := range users {
		acc := UserAccount{Keys: u, Enabled: true}
		if prev, ok := s.userStates[u.ID]; ok && prev.keys == u {
			acc.Name = prev.name
			acc.Enabled = prev.enabled.Load()
			acc.QuotaBytes = prev.quotaBytes.Load()
			acc.ExpireUnix = prev.expireUnix.Load()
			acc.UploadBytes = prev.uploadBytes.Load()
			acc.DownloadBytes = prev.downloadBytes.Load()
		}
		accounts[i] = acc
	}
	s.mu.Unlock()
	s.ReplaceAccounts(accounts)
}

// ReplaceAccounts updates the server's user table and policies live. Live
// traffic counters are preserved for unchanged user IDs/keys; removed,
// disabled, expired, or over-quota users have active sessions disconnected and
// UDP associations revoked immediately.
func (s *Server) ReplaceAccounts(accounts []UserAccount) {
	now := time.Now().Unix()
	active := make(map[handshake.User]bool, len(accounts))
	newUsers := make([]handshake.User, len(accounts))

	s.mu.Lock()
	newStates := make(map[[8]byte]*userState, len(accounts))
	newOrder := make([][8]byte, 0, len(accounts))
	for i, acc := range accounts {
		newUsers[i] = acc.Keys
		newOrder = append(newOrder, acc.Keys.ID)
		us, existed := s.userStates[acc.Keys.ID]
		if !existed || us.keys != acc.Keys {
			us = &userState{name: acc.Name, keys: acc.Keys, routes: s.routes.ForUser()}
			us.uploadBytes.Store(acc.UploadBytes)
			us.downloadBytes.Store(acc.DownloadBytes)
		} else {
			us.name = acc.Name
		}
		us.enabled.Store(acc.Enabled)
		us.quotaBytes.Store(acc.QuotaBytes)
		us.expireUnix.Store(acc.ExpireUnix)
		newStates[acc.Keys.ID] = us

		if isUserAllowedLocked(us, now) {
			active[acc.Keys] = true
		}
	}

	var revokedUDP [][8]byte
	for _, u := range s.cfg.Users {
		if !active[u] {
			revokedUDP = append(revokedUDP, u.ID)
		}
	}
	s.cfg.Users = newUsers
	s.userStates = newStates
	s.userOrder = newOrder
	s.publishUserMapLocked()

	var revokedConns []net.Conn
	for sc := range s.conns {
		if sc.admitted && !active[sc.user] {
			sc.revoked = true
			revokedConns = append(revokedConns, sc.c)
		}
	}
	udpSrv := s.udp
	s.mu.Unlock()

	if udpSrv != nil {
		for _, id := range revokedUDP {
			udpSrv.RevokeUser(id)
		}
	}
	for _, c := range revokedConns {
		c.Close()
	}
}

// KickUser immediately disconnects all active sessions and revokes UDP
// associations for users with the given name.
func (s *Server) KickUser(name string) int {
	if name == "" {
		return 0
	}
	s.mu.Lock()
	var ids [][8]byte
	for id, us := range s.userStates {
		if us.name == name {
			ids = append(ids, id)
		}
	}
	idSet := make(map[[8]byte]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}
	var revoked []net.Conn
	for sc := range s.conns {
		if sc.admitted && idSet[sc.user.ID] {
			sc.revoked = true
			revoked = append(revoked, sc.c)
		}
	}
	udpSrv := s.udp
	s.mu.Unlock()

	if udpSrv != nil {
		for _, id := range ids {
			udpSrv.RevokeUser(id)
		}
	}
	for _, c := range revoked {
		c.Close()
	}
	return len(revoked)
}

// KickUserID immediately disconnects all active sessions and revokes UDP
// associations for the user identified by id.
func (s *Server) KickUserID(id [8]byte) int {
	s.mu.Lock()
	var revoked []net.Conn
	for sc := range s.conns {
		if sc.admitted && sc.user.ID == id {
			sc.revoked = true
			revoked = append(revoked, sc.c)
		}
	}
	udpSrv := s.udp
	s.mu.Unlock()

	if udpSrv != nil {
		udpSrv.RevokeUser(id)
	}
	for _, c := range revoked {
		c.Close()
	}
	return len(revoked)
}

// ResetUserTraffic zeroes the live upload and download counters for user id.
func (s *Server) ResetUserTraffic(id [8]byte) bool {
	s.mu.Lock()
	us, ok := s.userStates[id]
	s.mu.Unlock()
	if !ok {
		return false
	}
	us.uploadBytes.Store(0)
	us.downloadBytes.Store(0)
	return true
}

func isUserAllowedLocked(us *userState, nowUnix int64) bool {
	if us == nil || !us.enabled.Load() {
		return false
	}
	if exp := us.expireUnix.Load(); exp > 0 && nowUnix > exp {
		return false
	}
	if q := us.quotaBytes.Load(); q > 0 && (us.uploadBytes.Load()+us.downloadBytes.Load()) >= q {
		return false
	}
	return true
}

// addPendingLocked tracks an unauthenticated connection. At the limit, the
// oldest one is evicted: it times out now, through the same quiet path as
// any other stranger. New connections always get in, so a flood of silent
// connections cannot lock out a client whose handshake takes one round trip.
func (s *Server) addPendingLocked(sc *serverConn) {
	for s.pending.Len() >= s.cfg.MaxPending {
		oldest := s.pending.Remove(s.pending.Front()).(*serverConn)
		oldest.pendEl = nil
		oldest.evicted.Store(true)
		oldest.c.SetReadDeadline(time.Now())
	}
	sc.pendEl = s.pending.PushBack(sc)
}

// admit moves an authenticated connection out of the pending set. It reports
// false at MaxConns or when the user is disabled, expired, or over quota; the
// connection then stays a stranger, because any answer would distinguish a
// rejection from a failed handshake.
func (s *Server) admit(sc *serverConn, user handshake.User) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateRunning || s.nConns >= s.cfg.MaxConns || !slices.Contains(s.cfg.Users, user) {
		return false
	}
	us, ok := s.userStates[user.ID]
	if !ok || us.keys != user || !isUserAllowedLocked(us, time.Now().Unix()) {
		return false
	}
	s.nConns++
	sc.admitted = true
	sc.user = user
	sc.userState = us
	us.activeSess.Add(1)
	if sc.pendEl != nil {
		s.pending.Remove(sc.pendEl)
		sc.pendEl = nil
	}
	return true
}

func (s *Server) forget(sc *serverConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.conns, sc)
	if sc.pendEl != nil {
		s.pending.Remove(sc.pendEl)
		sc.pendEl = nil
	}
	if sc.admitted {
		s.nConns--
		if sc.userState != nil {
			sc.userState.activeSess.Add(-1)
		}
	}
}

// strangerWait samples how long a connection may stay unauthenticated.
func (s *Server) strangerWait() time.Duration {
	lo, hi := s.cfg.StrangerMin, s.cfg.StrangerMax
	if lo <= 0 || hi < lo {
		d := s.src.current(time.Now())
		lo = time.Duration(d.StrangerSec.Lo) * time.Second
		hi = time.Duration(d.StrangerSec.Hi) * time.Second
	}
	return randDuration(lo, hi)
}

// randDuration returns a uniform duration in [lo, hi].
func randDuration(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)+1))
	if err != nil {
		return hi
	}
	return lo + time.Duration(n.Int64())
}

// serveConn runs one connection: read the first flight until it
// authenticates, then serve streams. Whatever fails, and whenever, the peer
// sees the same thing: silence while the server reads, then a FIN.
func (s *Server) serveConn(sc *serverConn) {
	conn := sc.c
	defer conn.Close()

	// Near an automatic epoch change two dialects are valid, so a client whose
	// clock is on the other side of the boundary still gets in.
	type attempt struct {
		d *dialect.Dialect
		f *handshake.ServerFlight
	}
	s.mu.Lock()
	users := s.cfg.Users
	s.mu.Unlock()
	var attempts []attempt
	for _, d := range s.src.acceptable(time.Now()) {
		attempts = append(attempts, attempt{d, handshake.NewServerFlight(d, users, s.replay.isReplay, rand.Reader)})
	}
	var d *dialect.Dialect
	buf := make([]byte, readChunk)
	var result *handshake.ServerResult
	var rejected bool

	for result == nil {
		n, err := conn.Read(buf)
		if n > 0 {
			live := attempts[:0]
			for _, a := range attempts {
				r, ferr := a.f.Feed(buf[:n])
				switch {
				case ferr == nil:
					// At the limit or policy rejection the connection stays a stranger.
					if s.admit(sc, r.User) {
						result, d = r, a.d
						s.handshakesOK.Add(1)
					} else {
						rejected = true
						s.handshakesRejected.Add(1)
					}
				case errors.Is(ferr, handshake.ErrIncomplete):
					live = append(live, a)
				}
				if ferr == nil {
					live = live[:0]
					break
				}
			}
			attempts = live
		}
		if result != nil {
			break
		}
		if err != nil {
			if !rejected {
				s.handshakesFailed.Add(1)
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() && !sc.evicted.Load() {
				closeQuietly(conn, buf)
			}
			return
		}
	}

	// The session takes over the connection.
	conn.SetReadDeadline(time.Time{})

	// A peer that does not read its flight must not hold this slot forever.
	conn.SetWriteDeadline(time.Now().Add(flightWriteTimeout))
	if _, err := conn.Write(result.Wire); err != nil {
		return
	}
	conn.SetWriteDeadline(time.Time{})

	w, err := result.Session.WriterS2C(d)
	if err != nil {
		return
	}
	r, err := result.Session.ReaderC2S(d)
	if err != nil {
		return
	}
	p := muxParams(result.Session.ConnParams)
	routes := sc.userState.routes
	opt := mux.Options{
		DialStream: func(ctx context.Context, a mux.Addr, peek mux.PeekInitial) (io.ReadWriteCloser, error) {
			return s.dialStream(ctx, a, routes, peek)
		},
		UDPBind: func(id [8]byte) (uint16, uint16, error) {
			if s.udp == nil {
				return 0, 0, errors.New("transport: UDP is off")
			}
			s.mu.Lock()
			allowed := !sc.revoked && s.state == stateRunning && isUserAllowedLocked(sc.userState, time.Now().Unix())
			userID := sc.user.ID
			udpSrv := s.udp
			s.mu.Unlock()
			if !allowed {
				return 0, 0, net.ErrClosed
			}
			if err := udpSrv.BindWithRoutes(userID, id, d, result.Session.UDPKeys(id), routes); err != nil {
				return 0, 0, err
			}
			// Re-check revocation/state after releasing Server.mu around Bind.
			s.mu.Lock()
			stillAllowed := !sc.revoked && s.state == stateRunning && isUserAllowedLocked(sc.userState, time.Now().Unix())
			s.mu.Unlock()
			if !stillAllowed {
				udpSrv.Unbind(id)
				return 0, 0, net.ErrClosed
			}
			lo, hi := udpSrv.Ports()
			return lo, hi, nil
		},
		RotBytes:       s.cfg.RotBytes,
		RotSec:         s.cfg.RotSec,
		RotStreams:     s.cfg.RotStreams,
		IdleJunkSec:    s.cfg.IdleJunkSec,
		GoAwayGraceSec: s.cfg.GoAwayGraceSec,
		DialTimeout:    s.cfg.DialTimeout,
	}
	sessionConn := &countingConn{
		Conn: withLeftover(conn, result.Leftover),
		srv:  s,
		us:   sc.userState,
	}
	mc := mux.New(mux.Server, sessionConn, w, r, p, opt)
	// Publish and start together: Close must never see a session that has
	// not started, and no session may start after Close.
	s.mu.Lock()
	if s.state != stateRunning || sc.revoked {
		s.mu.Unlock()
		return
	}
	sc.sess = mc
	mc.Start()
	s.mu.Unlock()
	<-mc.Dying()
}

func isLocalExitHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".localdomain") ||
		h == "ip6-localhost" ||
		h == "ip6-loopback"
}

func (s *Server) checkSOCKS5TargetPolicy(ctx context.Context, a mux.Addr) error {
	if s.policy == nil || s.cfg.AllowPrivate {
		return nil
	}
	cleanHost := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(a.Host), "["), "]")
	if ip, err := netip.ParseAddr(cleanHost); err == nil {
		if !s.policy.Allowed(ip) {
			return exitpolicy.ErrBlocked
		}
		return nil
	}
	if isLocalExitHostname(cleanHost) {
		return exitpolicy.ErrBlocked
	}
	rctx, cancel := context.WithTimeout(ctx, min(s.cfg.DialTimeout, 3*time.Second))
	defer cancel()
	if ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", cleanHost); err == nil {
		for _, ip := range ips {
			if !s.policy.Allowed(ip) {
				return exitpolicy.ErrBlocked
			}
		}
	}
	return nil
}

// exitDialContext connects a stream target, canceling promptly with ctx.
func (s *Server) exitDialContext(ctx context.Context, a mux.Addr) (io.ReadWriteCloser, error) {
	return s.dialStream(ctx, a, s.routes, nil)
}

func (s *Server) dialStream(ctx context.Context, a mux.Addr, routes *egress.Router, peek mux.PeekInitial) (io.ReadWriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if udp.IsTunnelAddr(a) {
		rwc, err := udp.ServeTunnelWithRoutes(s.policy, routes)
		if err != nil {
			return nil, err
		}
		return &udpTunnelCounter{
			ReadWriteCloser: rwc,
			tx:              &s.udpPacketsTX,
			rx:              &s.udpPacketsRX,
		}, nil
	}
	if IsCheckAddr(a) {
		return serveCheck(), nil
	}
	var observed string
	if peek != nil && a.Port != 53 && routes.TracksDomains() {
		ip, _ := netip.ParseAddr(a.Host)
		if routes.NeedsHost(ip) {
			if !s.policy.Allowed(ip) {
				return nil, &dialError{reason: mux.FailRefused, err: exitpolicy.ErrBlocked}
			}
			// Give web clients time for the OPEN_OK round trip. Keep the
			// wait short on other ports where the server may speak first.
			wait := 250 * time.Millisecond
			switch a.Port {
			case 80, 443, 8080, 8443:
				wait = 2 * time.Second
			}
			sctx, cancel := context.WithTimeout(ctx, min(wait, s.cfg.DialTimeout/2))
			err := peek(sctx, routeinfo.MaxSniffBytes, func(b []byte) bool {
				var more bool
				observed, more = routeinfo.Host(b)
				return !more
			})
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil && !errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
		}
	}
	proxy, reject := routes.MatchWithHost(a.Host, observed)
	if reject {
		return nil, &dialError{reason: mux.FailRefused, err: exitpolicy.ErrBlocked}
	}
	conn, err := s.dialTarget(ctx, a, proxy)
	if err == nil && a.Port == 53 && routes.TracksDomains() {
		return observeDNS(conn, routes), nil
	}
	return conn, err
}

func (s *Server) dialTarget(ctx context.Context, a mux.Addr, proxy *netx.SOCKS5Endpoint) (io.ReadWriteCloser, error) {
	if proxy != nil {
		if err := s.checkSOCKS5TargetPolicy(ctx, a); err != nil {
			return nil, &dialError{reason: mux.FailRefused, err: err}
		}
		conn, err := proxy.DialContext(ctx, a.ATYP, a.Host, a.Port, s.cfg.DialTimeout)
		if err == nil {
			return conn, nil
		}
		var repErr *netx.SOCKS5ReplyError
		if errors.As(err, &repErr) {
			if repErr.IsRefused() {
				return nil, &dialError{reason: mux.FailRefused, err: err}
			}
			if repErr.IsUnreachable() {
				return nil, &dialError{reason: mux.FailUnreachable, err: err}
			}
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return nil, &dialError{reason: mux.FailRefused, err: err}
		}
		if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
			return nil, &dialError{reason: mux.FailUnreachable, err: err}
		}
		return nil, err
	}
	dialer := net.Dialer{Timeout: s.cfg.DialTimeout, Control: s.policy.Control}
	conn, err := dialer.DialContext(ctx, "tcp", a.String())
	if err == nil {
		return conn, nil
	}
	if errors.Is(err, exitpolicy.ErrBlocked) || errors.Is(err, syscall.ECONNREFUSED) {
		return nil, &dialError{reason: mux.FailRefused, err: err}
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) {
		return nil, &dialError{reason: mux.FailUnreachable, err: err}
	}
	return nil, err
}

type dialError struct {
	reason byte
	err    error
}

func (e *dialError) Error() string    { return e.err.Error() }
func (e *dialError) Unwrap() error    { return e.err }
func (e *dialError) FailReason() byte { return e.reason }

// muxParams converts per-connection dialect parameters for the mux.
func muxParams(cp *dialect.ConnParams) mux.Params {
	return mux.Params{
		RotBytes:    cp.RotBytes,
		RotSec:      cp.RotSec,
		RotStreams:  cp.RotStreams,
		HoldMs:      cp.HoldMs,
		IdleJunkSec: cp.IdleJunkSec,
		Window:      cp.Window,
		CreditBatch: cp.CreditBatch,
		BulkFlush:   cp.BulkFlush,
		WriteBatch:  [2]int{cp.WriteBatchLo, cp.WriteBatchHi},
	}
}

// closeQuietly sends a FIN and keeps discarding input for a moment. Closing a
// socket with unread data would send a RST, which a prober could use to
// detect how much the server has read.
func closeQuietly(conn net.Conn, buf []byte) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	tc.CloseWrite()
	conn.SetReadDeadline(time.Now().Add(randDuration(closeGraceMin, closeGraceMax)))
	if len(buf) > 0 {
		io.CopyBuffer(io.Discard, conn, buf)
	} else {
		io.Copy(io.Discard, conn)
	}
}

// leftoverConn serves bytes that arrived with the handshake flight before
// reading from the socket: they already belong to the session.
type leftoverConn struct {
	net.Conn
	pending []byte
}

func (c *leftoverConn) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// CloseWrite keeps half-close available through the wrapper, for the session's
// graceful close.
func (c *leftoverConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func withLeftover(conn net.Conn, leftover []byte) net.Conn {
	if len(leftover) == 0 {
		return conn
	}
	return &leftoverConn{Conn: conn, pending: leftover}
}

// countingConn tracks session wire bytes for server and per-user accounting
// and disconnects immediately if a user's byte quota is reached mid-session.
type countingConn struct {
	net.Conn
	srv    *Server
	us     *userState
	kicked atomic.Bool
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.srv.bytesRX.Add(int64(n))
		if c.us != nil {
			c.us.uploadBytes.Add(int64(n))
			c.enforceQuota()
		}
	}
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.srv.bytesTX.Add(int64(n))
		if c.us != nil {
			c.us.downloadBytes.Add(int64(n))
			c.enforceQuota()
		}
	}
	return n, err
}

func (c *countingConn) enforceQuota() {
	if isUserAllowedLocked(c.us, time.Now().Unix()) {
		return
	}
	if c.kicked.Swap(true) {
		return
	}
	_ = c.Conn.Close()
	if c.srv.udp != nil {
		id := c.us.keys.ID
		go c.srv.udp.RevokeUser(id)
	}
}

func (c *countingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// udpTunnelCounter counts length-prefixed datagram tunnel frames in both
// directions (Write = client to exit = rx, Read = exit to client = tx).
type udpTunnelCounter struct {
	io.ReadWriteCloser
	tx, rx *atomic.Int64

	rMu    sync.Mutex
	rState frameCounter

	wMu    sync.Mutex
	wState frameCounter
}

type frameCounter struct {
	hdr    [2]byte
	hdrN   int
	remain int
}

func (f *frameCounter) feed(p []byte) int64 {
	var completed int64
	for len(p) > 0 {
		if f.remain == 0 {
			need := 2 - f.hdrN
			take := min(need, len(p))
			copy(f.hdr[f.hdrN:], p[:take])
			f.hdrN += take
			p = p[take:]
			if f.hdrN < 2 {
				break
			}
			f.remain = int(binary.BigEndian.Uint16(f.hdr[:]))
			f.hdrN = 0
			if f.remain == 0 {
				completed++
			}
			continue
		}
		take := min(f.remain, len(p))
		f.remain -= take
		p = p[take:]
		if f.remain == 0 {
			completed++
		}
	}
	return completed
}

func (u *udpTunnelCounter) Read(p []byte) (int, error) {
	n, err := u.ReadWriteCloser.Read(p)
	if n > 0 {
		u.rMu.Lock()
		pkts := u.rState.feed(p[:n])
		u.rMu.Unlock()
		if pkts > 0 {
			u.tx.Add(pkts)
		}
	}
	return n, err
}

func (u *udpTunnelCounter) Write(p []byte) (int, error) {
	n, err := u.ReadWriteCloser.Write(p)
	if n > 0 {
		u.wMu.Lock()
		pkts := u.wState.feed(p[:n])
		u.wMu.Unlock()
		if pkts > 0 {
			u.rx.Add(pkts)
		}
	}
	return n, err
}

func (u *udpTunnelCounter) CloseWrite() error {
	if cw, ok := u.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return u.ReadWriteCloser.Close()
}
