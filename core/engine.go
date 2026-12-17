package core

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"protom/internal/balance"
	"protom/internal/config"
	"protom/internal/httpproxy"
	"protom/internal/mux"
	"protom/internal/netx"
	"protom/internal/profiles"
	"protom/internal/socks5"
)

const (
	defaultSubscriberBuf = 32
	rollbackTimeout      = 5 * time.Second
)

type serverObs struct {
	state     ServerHealth
	latencyMs int64
}

type session struct {
	id          uint64
	mode        Mode
	profileID   string
	profileName string
	startedAt   time.Time

	ctx    context.Context
	cancel context.CancelFunc

	startDone chan struct{}
	stopDone  chan struct{}

	runtime    *Runtime
	socksEntry *socks5.Server
	httpEntry  *httpproxy.Server
	socksAddr  string
	httpAddr   string
	sysProxy   SystemProxyHook
	proxySet   bool
	tunSess    TunSession

	wg sync.WaitGroup

	payloadTx atomic.Int64
	payloadRx atomic.Int64

	obsMu       sync.Mutex
	serverObs   []serverObs
	rollbackMu  sync.Mutex
	rollbackErr error
}

func (s *session) recordPayload(tx, rx int64) {
	if tx > 0 {
		s.payloadTx.Add(tx)
	}
	if rx > 0 {
		s.payloadRx.Add(rx)
	}
}

func (s *session) serverStateLocked() ServerHealth {
	if len(s.serverObs) == 0 {
		return ServerUnknown
	}
	var anyOK, anyFailed, anyKnown bool
	for _, o := range s.serverObs {
		switch o.state {
		case ServerOK:
			anyOK = true
			anyKnown = true
		case ServerFailed, ServerDegraded:
			anyFailed = true
			anyKnown = true
		}
	}
	if !anyKnown {
		return ServerUnknown
	}
	if anyOK && anyFailed {
		return ServerDegraded
	}
	if anyOK {
		return ServerOK
	}
	return ServerFailed
}

func (s *session) currentServerState() ServerHealth {
	s.obsMu.Lock()
	defer s.obsMu.Unlock()
	return s.serverStateLocked()
}

// Engine manages the serialized lifecycle of one protoM client session.
type Engine struct {
	mu          sync.Mutex
	state       State
	sessionID   uint64
	active      *session
	lastErr     string
	lastStopErr error

	subNext uint64
	subs    map[uint64]chan Event
}

// NewEngine creates an idle Engine with zero global state.
func NewEngine() *Engine {
	return &Engine{
		state: StateIdle,
		subs:  make(map[uint64]chan Event),
	}
}

// Subscribe registers a non-blocking subscriber for versioned lifecycle and
// server-health events. The returned cancel function is idempotent.
func (e *Engine) Subscribe() (<-chan Event, func()) {
	e.mu.Lock()
	e.subNext++
	id := e.subNext
	ch := make(chan Event, defaultSubscriberBuf)
	e.subs[id] = ch
	e.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			e.mu.Lock()
			delete(e.subs, id)
			e.mu.Unlock()
		})
	}
	return ch, cancel
}

func (e *Engine) emitLocked(ev Event) {
	if ev.SessionID < e.sessionID {
		return // discard stale events from previous sessions
	}
	ev.Version = EventVersion
	ev.Error = profiles.SanitizeText(ev.Error)
	for _, ch := range e.subs {
		select {
		case ch <- ev:
		default:
			// Drop oldest queued event so subscribers never stall the engine.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

// Start transitions the Engine from idle/failed -> starting -> running.
// On any error or context cancellation, all partially acquired resources are
// rolled back in strict reverse order.
func (e *Engine) Start(ctx context.Context, req StartRequest) (uint64, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	e.mu.Lock()
	if e.state != StateIdle && e.state != StateFailed {
		e.mu.Unlock()
		return 0, ErrBusy
	}
	e.sessionID++
	sid := e.sessionID
	sessCtx, sessCancel := context.WithCancel(context.Background())
	sess := &session{
		id:          sid,
		mode:        req.Mode,
		profileID:   req.ProfileID,
		profileName: profiles.SanitizeText(req.ProfileName),
		ctx:         sessCtx,
		cancel:      sessCancel,
		startDone:   make(chan struct{}),
		stopDone:    make(chan struct{}),
	}
	e.state = StateStarting
	e.active = sess
	e.lastErr = ""
	e.emitLocked(Event{
		SessionID:   sid,
		State:       StateStarting,
		ServerState: ServerUnknown,
	})
	e.mu.Unlock()

	// Cancel session startup if caller's ctx is canceled during Start.
	// Once Start returns, stopLink detaches so caller's short-lived startup
	// context does not tear down the running session.
	stopLink := context.AfterFunc(ctx, sessCancel)
	defer stopLink()

	var rollbacks []func()
	addRollback := func(fn func()) {
		rollbacks = append(rollbacks, fn)
	}
	runRollbacks := func() {
		for i := len(rollbacks) - 1; i >= 0; i-- {
			rollbacks[i]()
		}
		sess.wg.Wait()
	}

	failStart := func(err error) (uint64, error) {
		sessCancel()
		runRollbacks()

		cleanErr := profiles.RedactError(err)
		e.mu.Lock()
		// If Stop() intervened during Start(), Stop() owns the transition to idle.
		if e.state == StateStopping && e.active == sess {
			close(sess.startDone)
			e.mu.Unlock()
			return 0, err
		}
		if e.active == sess {
			e.active = nil
		}
		e.state = StateFailed
		e.lastErr = cleanErr
		e.emitLocked(Event{
			SessionID:   sid,
			State:       StateFailed,
			ServerState: ServerUnknown,
			Error:       cleanErr,
		})
		close(sess.startDone)
		e.mu.Unlock()
		return 0, err
	}

	if err := sessCtx.Err(); err != nil {
		return failStart(err)
	}
	if !isValidMode(req.Mode) {
		return failStart(ErrInvalidMode)
	}
	if req.Config == nil {
		return failStart(&CodedError{Code: "invalid_config", Message: "client config is required"})
	}
	if req.Mode == ModeSystemProxy && req.SystemProxy == nil {
		return failStart(fmt.Errorf("%w: SystemProxyHook is required for system-proxy mode", ErrMissingHook))
	}
	if req.Mode == ModeTUN && req.TunHook == nil {
		return failStart(fmt.Errorf("%w: TunHook is required for tun mode", ErrMissingHook))
	}

	// Copy client config so per-session overrides never mutate the caller's struct.
	cfgCopy := *req.Config
	if req.HTTPAddr != "" {
		cfgCopy.HTTP = req.HTTPAddr
	}
	allowEmptySOCKS5 := req.Mode == ModeTUN || req.SkipLocalListeners
	if req.Mode == ModeSystemProxy && cfgCopy.HTTP == "" {
		cfgCopy.HTTP = "127.0.0.1:0"
	}

	if err := cfgCopy.ValidateWithOptions(!allowEmptySOCKS5); err != nil {
		return failStart(&CodedError{Code: "invalid_config", Message: profiles.RedactError(err), Err: err})
	}
	if !req.AllowExternalListen {
		if !req.SkipLocalListeners && cfgCopy.SOCKS5 != "" && !netx.IsLoopbackListen(cfgCopy.SOCKS5) {
			return failStart(&CodedError{
				Code:    string(profiles.CodeExternalListen),
				Message: fmt.Sprintf("socks5 listen address %q is not loopback; explicit approval required", cfgCopy.SOCKS5),
			})
		}
		if !req.SkipLocalListeners && cfgCopy.HTTP != "" && !netx.IsLoopbackListen(cfgCopy.HTTP) {
			return failStart(&CodedError{
				Code:    string(profiles.CodeExternalListen),
				Message: fmt.Sprintf("http listen address %q is not loopback; explicit approval required", cfgCopy.HTTP),
			})
		}
	}

	if err := sessCtx.Err(); err != nil {
		return failStart(err)
	}

	// 1. Build balancer & transport clients.
	rt, err := BuildRuntime(&cfgCopy, RuntimeOptions{
		Hooks:            req.Hooks,
		Notice:           req.Notice,
		AllowEmptySOCKS5: allowEmptySOCKS5,
		ConnectTimeout:   req.ConnectTimeout,
		OnServerActivity: func(idx int, ok bool) {
			e.recordServerActivity(sid, idx, ok)
		},
	})
	if err != nil {
		return failStart(err)
	}
	sess.runtime = rt
	sess.obsMu.Lock()
	sess.serverObs = make([]serverObs, len(rt.Servers))
	for i := range sess.serverObs {
		sess.serverObs[i].state = ServerUnknown
	}
	sess.obsMu.Unlock()
	addRollback(func() {
		rt.Close()
	})

	if err := sessCtx.Err(); err != nil {
		return failStart(err)
	}

	var authUser, authPass string
	if cfgCopy.SOCKS5Auth != nil {
		authUser, authPass = cfgCopy.SOCKS5Auth.Username, cfgCopy.SOCKS5Auth.Password
	}

	dial := func(a mux.Addr, first []byte) (*mux.Stream, error) {
		return rt.Balancer.Open(a, first)
	}

	// 2. Open SOCKS5 listener if configured and not skipped.
	if !req.SkipLocalListeners && cfgCopy.SOCKS5 != "" {
		socksCfg := socks5.Config{
			Listen:        cfgCopy.SOCKS5,
			FirstDataWait: 50 * time.Millisecond,
			Username:      authUser,
			Password:      authPass,
			Dial:          dial,
			OnTraffic:     sess.recordPayload,
			UDP: func(recv func(mux.Addr, []byte)) (socks5.Association, error) {
				wrappedRecv := func(src mux.Addr, payload []byte) {
					sess.recordPayload(0, int64(len(payload)))
					recv(src, payload)
				}
				a, err := rt.Balancer.DialUDP(wrappedRecv)
				if err != nil {
					return nil, err
				}
				return &countingUDPAssoc{Association: a, onTx: func(n int64) { sess.recordPayload(n, 0) }}, nil
			},
		}
		if cfgCopy.QUICBlocked() {
			socksCfg.DropUDP = func(dst mux.Addr) bool { return dst.Port == 443 }
		}
		entry := socks5.New(socksCfg)
		if err := entry.Listen(); err != nil {
			return failStart(&CodedError{Code: "listen_failed", Message: fmt.Sprintf("socks5 listen: %s", profiles.RedactError(err)), Err: err})
		}
		sess.socksEntry = entry
		sess.socksAddr = entry.Addr().String()
		addRollback(func() {
			_ = entry.Close()
		})
		sess.wg.Add(1)
		go func() {
			defer sess.wg.Done()
			_ = entry.Serve()
		}()
	}

	if err := sessCtx.Err(); err != nil {
		return failStart(err)
	}

	// 3. Open HTTP listener if configured (always bound in ModeSystemProxy).
	needHTTP := (!req.SkipLocalListeners && cfgCopy.HTTP != "") || req.Mode == ModeSystemProxy
	if needHTTP {
		httpListen := cfgCopy.HTTP
		if httpListen == "" {
			httpListen = "127.0.0.1:0"
		}
		httpEntry := httpproxy.New(httpproxy.Config{
			Listen:    httpListen,
			Username:  authUser,
			Password:  authPass,
			Dial:      dial,
			OnTraffic: sess.recordPayload,
		})
		if err := httpEntry.Listen(); err != nil {
			return failStart(&CodedError{Code: "listen_failed", Message: fmt.Sprintf("http listen: %s", profiles.RedactError(err)), Err: err})
		}
		sess.httpEntry = httpEntry
		sess.httpAddr = httpEntry.Addr().String()
		addRollback(func() {
			_ = httpEntry.Close()
		})
		sess.wg.Add(1)
		go func() {
			defer sess.wg.Done()
			_ = httpEntry.Serve()
		}()
	}

	if err := sessCtx.Err(); err != nil {
		return failStart(err)
	}

	// 4. Apply OS system proxy ONLY after HTTP listener is bound and serving.
	if req.Mode == ModeSystemProxy {
		if sess.httpAddr == "" {
			return failStart(&CodedError{Code: "listen_failed", Message: "HTTP listener is not ready for system-proxy mode"})
		}
		if err := req.SystemProxy.Apply(sessCtx, sess.httpAddr, sess.socksAddr); err != nil {
			return failStart(&CodedError{Code: "system_proxy_failed", Message: profiles.RedactError(err), Err: err})
		}
		sess.sysProxy = req.SystemProxy
		sess.proxySet = true
		addRollback(func() {
			rctx, cancel := context.WithTimeout(context.Background(), rollbackTimeout)
			defer cancel()
			if rerr := req.SystemProxy.Restore(rctx); rerr != nil {
				sess.rollbackMu.Lock()
				if sess.rollbackErr == nil {
					sess.rollbackErr = wrapRestoreErr("system-proxy", rerr)
				}
				sess.rollbackMu.Unlock()
			}
		})
	}

	if err := sessCtx.Err(); err != nil {
		return failStart(err)
	}

	// 5. Start TUN stack if in ModeTUN.
	if req.Mode == ModeTUN {
		ts, err := req.TunHook.Start(sessCtx, TunStartRequest{
			Config:    &cfgCopy,
			Servers:   rt.Servers,
			Balancer:  rt.Balancer,
			OnPayload: sess.recordPayload,
			OnServerErr: func(err error) {
				if err != nil {
					e.setSessionError(sid, profiles.RedactError(err))
				}
			},
		})
		if err != nil {
			return failStart(&CodedError{Code: "tun_failed", Message: profiles.RedactError(err), Err: err})
		}
		sess.tunSess = ts
		addRollback(func() {
			if cerr := ts.Close(); cerr != nil {
				sess.rollbackMu.Lock()
				if sess.rollbackErr == nil {
					sess.rollbackErr = wrapRestoreErr("tun", cerr)
				}
				sess.rollbackMu.Unlock()
			}
		})
	}

	// Final commit check under engine lock.
	e.mu.Lock()
	if sessCtx.Err() != nil || e.state != StateStarting || e.active != sess {
		e.mu.Unlock()
		err := sessCtx.Err()
		if err == nil {
			err = context.Canceled
		}
		return failStart(err)
	}
	sess.startedAt = time.Now()
	e.state = StateRunning
	e.emitLocked(Event{
		SessionID:   sid,
		State:       StateRunning,
		ServerState: sess.currentServerState(),
	})
	close(sess.startDone)
	e.mu.Unlock()
	return sid, nil
}

// Stop stops the active session cleanly, rolling back OS settings, closing
// listeners, active streams/UDP associations, and balancer, and waiting for
// background goroutines up to ctx deadline. Stop is idempotent and safe to call
// while idle, failed, starting, or already stopping.
func (e *Engine) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	e.mu.Lock()
	switch e.state {
	case StateIdle:
		e.mu.Unlock()
		return nil
	case StateFailed:
		e.state = StateIdle
		e.active = nil
		e.mu.Unlock()
		return nil
	case StateStopping:
		sess := e.active
		e.mu.Unlock()
		if sess == nil {
			return nil
		}
		select {
		case <-sess.stopDone:
			e.mu.Lock()
			err := e.lastStopErr
			e.mu.Unlock()
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	sess := e.active
	wasStarting := e.state == StateStarting
	e.state = StateStopping
	sess.cancel()
	e.emitLocked(Event{
		SessionID:   sess.id,
		State:       StateStopping,
		ServerState: sess.currentServerState(),
	})
	e.mu.Unlock()

	var restoreErr error
	if wasStarting {
		// Wait for Start() to finish its LIFO rollback.
		select {
		case <-sess.startDone:
			sess.rollbackMu.Lock()
			restoreErr = sess.rollbackErr
			sess.rollbackMu.Unlock()
		case <-ctx.Done():
			go func() {
				<-sess.startDone
				sess.rollbackMu.Lock()
				rerr := sess.rollbackErr
				sess.rollbackMu.Unlock()
				e.finishStop(sess, rerr)
			}()
			return ctx.Err()
		}
	} else {
		// Reverse-order teardown: TUN -> SystemProxy -> HTTP -> SOCKS5 -> Balancer/Clients.
		if sess.tunSess != nil {
			if err := sess.tunSess.Close(); err != nil {
				restoreErr = wrapRestoreErr("tun", err)
			}
		}
		if sess.proxySet && sess.sysProxy != nil {
			if err := sess.sysProxy.Restore(ctx); err != nil {
				re := wrapRestoreErr("system-proxy", err)
				if restoreErr == nil {
					restoreErr = re
				} else {
					restoreErr = errors.Join(restoreErr, re)
				}
			}
		}
		if sess.httpEntry != nil {
			_ = sess.httpEntry.Close()
		}
		if sess.socksEntry != nil {
			_ = sess.socksEntry.Close()
		}
		if sess.runtime != nil {
			sess.runtime.Close()
		}

		// Wait for listener Serve() goroutines within ctx deadline.
		waitCh := make(chan struct{})
		go func() {
			sess.wg.Wait()
			close(waitCh)
		}()
		select {
		case <-waitCh:
		case <-ctx.Done():
			go func() {
				<-waitCh
				e.finishStop(sess, restoreErr)
			}()
			return ctx.Err()
		}
	}

	e.finishStop(sess, restoreErr)
	return restoreErr
}

func (e *Engine) finishStop(sess *session, restoreErr error) {
	e.mu.Lock()
	if e.active == sess {
		e.active = nil
		e.state = StateIdle
		e.lastStopErr = restoreErr
		if restoreErr != nil {
			e.lastErr = profiles.RedactError(restoreErr)
		}
		e.emitLocked(Event{
			SessionID:   sess.id,
			State:       StateIdle,
			ServerState: ServerUnknown,
			Error:       e.lastErr,
		})
	}
	close(sess.stopDone)
	e.mu.Unlock()
}

// Snapshot returns a consistent, secret-free point-in-time snapshot of Engine
// state, server health, and traffic counters.
func (e *Engine) Snapshot() Snapshot {
	e.mu.Lock()
	snap := Snapshot{
		SessionID:   e.sessionID,
		State:       e.state,
		ServerState: ServerUnknown,
		LastError:   e.lastErr,
	}
	sess := e.active
	e.mu.Unlock()

	if sess == nil {
		return snap
	}

	snap.Mode = sess.mode
	snap.ProfileID = sess.profileID
	snap.ProfileName = sess.profileName
	snap.SOCKS5Addr = sess.socksAddr
	snap.HTTPAddr = sess.httpAddr
	snap.StartedAt = sess.startedAt
	if !sess.startedAt.IsZero() && snap.State == StateRunning {
		if d := time.Since(sess.startedAt); d > 0 {
			snap.UptimeSec = int64(d / time.Second)
		}
	}
	snap.Counters.PayloadTxBytes = sess.payloadTx.Load()
	snap.Counters.PayloadRxBytes = sess.payloadRx.Load()

	rt := sess.runtime
	if rt == nil {
		return snap
	}

	var bStats []balance.ServerStatus
	if rt.Balancer != nil {
		bStats = rt.Balancer.Status()
	}

	sess.obsMu.Lock()
	obsCopy := make([]serverObs, len(sess.serverObs))
	copy(obsCopy, sess.serverObs)
	sess.obsMu.Unlock()

	servers := make([]ServerSnapshot, len(rt.Clients))
	var anyOK, anyFailed, anyKnown bool
	for i, tc := range rt.Clients {
		cs := tc.Status()
		var failures int
		var cooling bool
		if i < len(bStats) {
			failures = bStats[i].Failures
			cooling = bStats[i].Cooling
		}
		udpTx, udpRx := rt.DirectUDPStats(i)

		st := ServerUnknown
		var latMs int64
		if i < len(obsCopy) {
			st = obsCopy[i].state
			latMs = obsCopy[i].latencyMs
		}
		if cooling {
			st = ServerFailed
		}
		switch st {
		case ServerOK:
			anyOK = true
			anyKnown = true
		case ServerFailed, ServerDegraded:
			anyFailed = true
			anyKnown = true
		}

		var srv config.Link
		if i < len(rt.Servers) {
			srv = rt.Servers[i]
		}
		servers[i] = ServerSnapshot{
			Index:            i,
			Name:             serverDisplayName(srv, i),
			Address:          profiles.SanitizeText(srv.Server),
			State:            st,
			LatencyMs:        latMs,
			PoolConns:        cs.PoolConns,
			ActiveStreams:    cs.ActiveStreams,
			CutoffLimit:      cs.CutoffLimit,
			Failures:         failures,
			Cooling:          cooling,
			TransportTxBytes: cs.BytesSent,
			TransportRxBytes: cs.BytesRecv,
			DirectUDPTxBytes: udpTx,
			DirectUDPRxBytes: udpRx,
		}

		snap.Counters.TransportTxBytes += cs.BytesSent
		snap.Counters.TransportRxBytes += cs.BytesRecv
		snap.Counters.DirectUDPTxBytes += udpTx
		snap.Counters.DirectUDPRxBytes += udpRx
		snap.Counters.PoolConns += cs.PoolConns
		snap.Counters.ActiveStreams += cs.ActiveStreams
		if cs.CutoffLimit > 0 && (snap.Counters.CutoffLimit == 0 || cs.CutoffLimit < snap.Counters.CutoffLimit) {
			snap.Counters.CutoffLimit = cs.CutoffLimit
		}
		snap.Counters.Failures += failures
		if cooling {
			snap.Counters.Cooling++
		}
	}

	snap.Servers = servers
	switch {
	case !anyKnown:
		snap.ServerState = ServerUnknown
	case anyOK && anyFailed:
		snap.ServerState = ServerDegraded
	case anyOK:
		snap.ServerState = ServerOK
	default:
		snap.ServerState = ServerFailed
	}
	return snap
}

func (e *Engine) recordServerActivity(sid uint64, idx int, ok bool) {
	e.mu.Lock()
	sess := e.active
	if sess == nil || sess.id != sid {
		e.mu.Unlock()
		return // discard stale activity from an old session
	}
	state := e.state
	e.mu.Unlock()

	sess.obsMu.Lock()
	if idx < 0 || idx >= len(sess.serverObs) {
		sess.obsMu.Unlock()
		return
	}
	prevAgg := sess.serverStateLocked()
	if ok {
		sess.serverObs[idx].state = ServerOK
	} else {
		sess.serverObs[idx].state = ServerFailed
	}
	nextAgg := sess.serverStateLocked()
	sess.obsMu.Unlock()

	if nextAgg != prevAgg {
		e.mu.Lock()
		if e.active == sess && e.sessionID == sid {
			e.emitLocked(Event{
				SessionID:   sid,
				State:       state,
				ServerState: nextAgg,
			})
		}
		e.mu.Unlock()
	}
}

func (e *Engine) recordServerProbe(sid uint64, idx int, reachable bool, latencyMs int64) {
	e.mu.Lock()
	sess := e.active
	if sess == nil || sess.id != sid {
		e.mu.Unlock()
		return
	}
	state := e.state
	e.mu.Unlock()

	sess.obsMu.Lock()
	if idx < 0 || idx >= len(sess.serverObs) {
		sess.obsMu.Unlock()
		return
	}
	prevAgg := sess.serverStateLocked()
	if reachable {
		sess.serverObs[idx].state = ServerOK
		sess.serverObs[idx].latencyMs = latencyMs
	} else {
		sess.serverObs[idx].state = ServerFailed
	}
	nextAgg := sess.serverStateLocked()
	sess.obsMu.Unlock()

	if nextAgg != prevAgg {
		e.mu.Lock()
		if e.active == sess && e.sessionID == sid {
			e.emitLocked(Event{
				SessionID:   sid,
				State:       state,
				ServerState: nextAgg,
			})
		}
		e.mu.Unlock()
	}
}

func (e *Engine) setSessionError(sid uint64, msg string) {
	clean := profiles.SanitizeText(msg)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.active == nil || e.active.id != sid {
		return
	}
	e.lastErr = clean
	e.emitLocked(Event{
		SessionID:   sid,
		State:       e.state,
		ServerState: e.active.currentServerState(),
		Error:       clean,
	})
}

type countingUDPAssoc struct {
	socks5.Association
	onTx func(int64)
}

func (c *countingUDPAssoc) Send(dst mux.Addr, payload []byte) error {
	err := c.Association.Send(dst, payload)
	if err == nil && len(payload) > 0 && c.onTx != nil {
		c.onTx(int64(len(payload)))
	}
	return err
}
