package minidpi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"

	"protom/internal/handshake"
	"protom/internal/mux"
	"protom/internal/transport"
)

// exchange is one application request and its response. Every traffic class
// carries the same application workload.
type exchange struct{ req, resp int }

// newPlan draws a browser-like workload: a few requests with heavy-tailed
// response sizes.
func newPlan(rng *rand.Rand) []exchange {
	plan := make([]exchange, 1+rng.IntN(4))
	for i := range plan {
		resp := math.Exp(rng.NormFloat64()*1.6 + 9) // median about 8 KiB
		plan[i] = exchange{
			req:  150 + rng.IntN(750),
			resp: max(512, min(int(resp), 256<<10)),
		}
	}
	return plan
}

// startBackend runs the application server: it reads requests and answers
// with the size they ask for. Random bytes stand in for page content.
func startBackend(tlsCfg *tls.Config) (net.Listener, error) {
	var ln net.Listener
	var err error
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveApp(c)
		}
	}()
	return ln, nil
}

func serveApp(c net.Conn) {
	defer c.Close()
	var hdr [8]byte
	for {
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		pad := int(binary.BigEndian.Uint32(hdr[:4]))
		resp := int(binary.BigEndian.Uint32(hdr[4:]))
		if _, err := io.CopyN(io.Discard, c, int64(pad)); err != nil {
			return
		}
		body := make([]byte, resp)
		crand.Read(body)
		if _, err := c.Write(body); err != nil {
			return
		}
	}
}

// request builds an exchange's request bytes.
func request(e exchange) []byte {
	req := make([]byte, 8+e.req)
	binary.BigEndian.PutUint32(req[:4], uint32(e.req))
	binary.BigEndian.PutUint32(req[4:8], uint32(e.resp))
	crand.Read(req[8:])
	return req
}

// doExchange runs one request and response over any stream.
func doExchange(s io.ReadWriter, e exchange) error {
	if _, err := s.Write(request(e)); err != nil {
		return err
	}
	_, err := io.CopyN(io.Discard, s, int64(e.resp))
	return err
}

// DialectSecret derives a server's dialect secret from a run seed, so a run
// is repeatable.
func DialectSecret(seed uint64, server int) [32]byte {
	var secret [32]byte
	r := rand.NewChaCha8([32]byte{byte(seed), byte(seed >> 8), byte(seed >> 16), byte(seed >> 24), byte(server), byte(server >> 8), 'd'})
	r.Read(secret[:])
	return secret
}

// CaptureProtoM captures conns client sessions against one real protoM server
// running the given dialect secret.
func CaptureProtoM(secret [32]byte, group string, conns int, seed uint64, noShield bool) ([]*Trace, error) {
	rng := rand.New(rand.NewPCG(seed, 0x70726f746f))
	var user handshake.User
	crand.Read(user.ID[:])
	crand.Read(user.PSK[:])

	backend, err := startBackend(nil)
	if err != nil {
		return nil, err
	}
	defer backend.Close()
	srv, err := transport.NewServer(transport.ServerConfig{
		Users:         []handshake.User{user},
		DialectSecret: secret,
		Epoch:         "minidpi",
		Listen:        "127.0.0.1:0",
		NoShield:      noShield,
		AllowPrivate:  true,
	})
	if err != nil {
		return nil, err
	}
	if err := srv.Listen(); err != nil {
		return nil, err
	}
	go srv.Serve()
	defer srv.Close()

	p, err := newProxy(srv.Addr().String(), pathDelay)
	if err != nil {
		return nil, err
	}
	host, ps, _ := net.SplitHostPort(backend.Addr().String())
	port, _ := strconv.Atoi(ps)
	target := mux.Addr{ATYP: 1, Host: host, Port: uint16(port)}

	var firstErr error
	for i := 0; i < conns; i++ {
		cli := transport.NewClient(transport.ClientConfig{
			Server:        p.Addr(),
			User:          user,
			DialectSecret: secret,
			Epoch:         "minidpi",
			NoShield:      noShield,
		})
		for _, e := range newPlan(rng) {
			// As the SOCKS5 entry does with a TLS ClientHello: the request
			// leaves with the stream's OPEN.
			st, err := cli.DialWith(target, request(e))
			if err == nil {
				err = st.WaitReady()
			}
			if err == nil {
				_, err = io.CopyN(io.Discard, st, int64(e.resp))
				st.Close()
			}
			if err != nil && firstErr == nil {
				firstErr = fmt.Errorf("protom session: %w", err)
			}
		}
		cli.Close()
	}
	traces := p.Close()
	if firstErr != nil {
		return nil, firstErr
	}
	return label(traces, "protom", group, true), nil
}

func label(traces []*Trace, class, group string, positive bool) []*Trace {
	out := traces[:0]
	for _, t := range traces {
		// A connection with no traffic both ways says nothing.
		if len(t.Head[C2S]) == 0 || len(t.Head[S2C]) == 0 {
			continue
		}
		t.Class, t.Group, t.Positive = class, group, positive
		out = append(out, t)
	}
	return out
}

// CaptureTLS13 captures real TLS 1.3 sessions from Go's crypto/tls.
func CaptureTLS13(group string, conns int, seed uint64) ([]*Trace, error) {
	cfg, err := selfSignedTLS()
	if err != nil {
		return nil, err
	}
	backend, err := startBackend(cfg)
	if err != nil {
		return nil, err
	}
	defer backend.Close()
	dial := func(addr string) (io.ReadWriteCloser, error) {
		return tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	}
	return captureDirect(backend.Addr().String(), dial, "tls13", group, conns, seed)
}

// CaptureCleartext captures the application protocol with no encryption and
// an HTTP-like first line, the easy end of the negative class.
func CaptureCleartext(group string, conns int, seed uint64) ([]*Trace, error) {
	backend, err := startBackend(nil)
	if err != nil {
		return nil, err
	}
	defer backend.Close()
	rng := rand.New(rand.NewPCG(seed, 0x68747470))
	p, err := newProxy(backend.Addr().String(), pathDelay)
	if err != nil {
		return nil, err
	}
	for i := 0; i < conns; i++ {
		c, err := net.Dial("tcp", p.Addr())
		if err != nil {
			p.Close()
			return nil, err
		}
		for _, e := range newPlan(rng) {
			// The request body is text, so most of the wire is too.
			req := make([]byte, 8+e.req)
			binary.BigEndian.PutUint32(req[:4], uint32(e.req))
			binary.BigEndian.PutUint32(req[4:8], uint32(e.resp))
			copy(req[8:], "GET /index.html HTTP/1.1\r\nHost: example.test\r\n"+strings.Repeat("X-Pad: text\r\n", e.req/13+1))
			if _, err := c.Write(req); err != nil {
				break
			}
			if _, err := io.CopyN(io.Discard, c, int64(e.resp)); err != nil {
				break
			}
		}
		c.Close()
	}
	return label(p.Close(), "cleartext", group, false), nil
}

func captureDirect(addr string, dial func(string) (io.ReadWriteCloser, error), class, group string, conns int, seed uint64) ([]*Trace, error) {
	rng := rand.New(rand.NewPCG(seed, 0x74726166))
	p, err := newProxy(addr, pathDelay)
	if err != nil {
		return nil, err
	}
	for i := 0; i < conns; i++ {
		c, err := dial(p.Addr())
		if err != nil {
			p.Close()
			return nil, err
		}
		for _, e := range newPlan(rng) {
			if err := doExchange(c, e); err != nil {
				break
			}
		}
		c.Close()
	}
	return label(p.Close(), class, group, false), nil
}

func selfSignedTLS() (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "minidpi.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"minidpi.test"},
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// ---- simulated noise protocols ----

// step is one burst of a simulated connection: dir sends these writes.
type step struct {
	dir    int
	writes []int
	text   int // leading bytes of the first write drawn from printable ASCII
	pause  time.Duration
}

// simProfile is the wire shape of a family of fully encrypted protocols. These
// are not implementations: they send random bytes in sizes shaped like the
// family. Each "server" draws its own parameters, like a real deployment.
type simProfile struct {
	class string
	build func(rng *rand.Rand) func(plan []exchange, rng *rand.Rand) []step
}

// chunks cuts n bytes into writes of the sizes next returns, plus overhead.
func chunks(n, overhead int, next func() int) []int {
	var out []int
	for n > 0 {
		s := min(n, max(1, next()))
		out = append(out, s+overhead)
		n -= s
	}
	return out
}

// SimProfiles returns the simulated negative classes.
func SimProfiles() []simProfile {
	return []simProfile{
		{"sim-salted-aead", simSaltedAEAD(false)},
		{"sim-prefixed-aead", simSaltedAEAD(true)},
		{"sim-padded-hs", simPaddedHS},
		{"sim-size-mix", simSizeMix},
		{"sim-mux-tunnel", simMuxTunnel},
	}
}

// simSaltedAEAD has the shape of salted AEAD stream ciphers such as
// Shadowsocks: a salt, then length-prefixed chunks. With prefix set, the
// connection opens with a short fixed printable string, like deployments that
// disguise the first bytes to pass "fully random" blocking.
func simSaltedAEAD(prefix bool) func(*rand.Rand) func([]exchange, *rand.Rand) []step {
	return func(srv *rand.Rand) func([]exchange, *rand.Rand) []step {
		salt := []int{16, 24, 32}[srv.IntN(3)]
		read := []int{1400, 4096, 8192, 16384}[srv.IntN(4)]
		text := 0
		if prefix {
			text = 6 + srv.IntN(11)
		}
		return func(plan []exchange, _ *rand.Rand) []step {
			var steps []step
			first := true
			for _, e := range plan {
				w := chunks(e.req, 34, func() int { return read })
				s := step{dir: C2S, writes: w}
				if first {
					w[0] += salt + text + 18
					s.text = text
					first = false
				}
				steps = append(steps, s, step{dir: S2C, writes: chunks(e.resp, 34, func() int { return read })})
			}
			if len(steps) > 1 {
				steps[1].writes[0] += salt
			}
			return steps
		}
	}
}

// simPaddedHS has the shape of Elligator-handshake transports such as obfs4:
// large randomly padded handshakes, then frames up to a full segment.
func simPaddedHS(srv *rand.Rand) func([]exchange, *rand.Rand) []step {
	maxPad := 1000 + srv.IntN(7000)
	frame := 900 + srv.IntN(500)
	return func(plan []exchange, rng *rand.Rand) []step {
		steps := []step{
			{dir: C2S, writes: []int{64 + rng.IntN(maxPad)}},
			{dir: S2C, writes: []int{64 + rng.IntN(maxPad)}},
		}
		for _, e := range plan {
			steps = append(steps,
				step{dir: C2S, writes: chunks(e.req, 21, func() int { return frame })},
				step{dir: S2C, writes: chunks(e.resp, 21, func() int { return frame })})
		}
		return steps
	}
}

// simSizeMix is the deliberately hard negative: another protocol that shapes
// its packets with a two-component size mixture, as protoM's dialects do.
func simSizeMix(srv *rand.Rand) func([]exchange, *rand.Rand) []step {
	alo, ahi := 512+srv.IntN(200), 1100+srv.IntN(300)
	blo, bhi := 64+srv.IntN(64), 384+srv.IntN(128)
	mix := 50 + srv.IntN(41)
	hs := 100 + srv.IntN(600)
	return func(plan []exchange, rng *rand.Rand) []step {
		next := func() int {
			if rng.IntN(100) < mix {
				return alo + rng.IntN(ahi-alo)
			}
			return blo + rng.IntN(bhi-blo)
		}
		steps := []step{
			{dir: C2S, writes: []int{hs + rng.IntN(hs)}},
			{dir: S2C, writes: []int{hs/2 + rng.IntN(hs)}},
		}
		for _, e := range plan {
			steps = append(steps,
				step{dir: C2S, writes: chunks(e.req, 22, next)},
				step{dir: S2C, writes: chunks(e.resp, 22, next)})
		}
		return steps
	}
}

// simMuxTunnel has the shape of a multiplexed noise tunnel with flow control,
// the same class of design as protoM: small frames open each stream and return
// window credits during downloads, and the client holds a stream's first bytes
// briefly. It is the negative a protoM classifier should find hardest.
func simMuxTunnel(srv *rand.Rand) func([]exchange, *rand.Rand) []step {
	alo, ahi := 256+srv.IntN(700), 1000+srv.IntN(448)
	blo, bhi := 48+srv.IntN(100), 200+srv.IntN(400)
	mix := 30 + srv.IntN(61)
	hs := 96 + srv.IntN(900)
	window := 32<<10 + srv.IntN(96<<10)
	ctlLo, ctlHi := 36+srv.IntN(30), 70+srv.IntN(60)
	hold := time.Duration(srv.IntN(60)) * time.Millisecond
	return func(plan []exchange, rng *rand.Rand) []step {
		next := func() int {
			if rng.IntN(100) < mix {
				return alo + rng.IntN(ahi-alo)
			}
			return blo + rng.IntN(bhi-blo)
		}
		ctl := func() []int { return []int{ctlLo + rng.IntN(ctlHi-ctlLo)} }
		steps := []step{
			{dir: C2S, writes: []int{hs + rng.IntN(hs)}},
			{dir: S2C, writes: []int{hs/2 + rng.IntN(hs)}},
		}
		for _, e := range plan {
			steps = append(steps,
				step{dir: C2S, writes: ctl()},
				step{dir: S2C, writes: ctl()},
				step{dir: C2S, writes: chunks(e.req, 22, next), pause: hold})
			for left := e.resp; left > 0; left -= window {
				steps = append(steps, step{dir: S2C, writes: chunks(min(left, window), 22, next)})
				if left > window {
					steps = append(steps, step{dir: C2S, writes: ctl()})
				}
			}
		}
		return steps
	}
}

// CaptureSim captures conns sessions of one simulated server.
func CaptureSim(prof simProfile, group string, conns int, seed uint64) ([]*Trace, error) {
	srvRng := rand.New(rand.NewPCG(seed, 0x736572766572))
	script := prof.build(srvRng)
	rng := rand.New(rand.NewPCG(seed, 0x636f6e6e))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	p, err := newProxy(ln.Addr().String(), pathDelay)
	if err != nil {
		return nil, err
	}
	for i := 0; i < conns; i++ {
		steps := script(newPlan(rng), rng)
		done := make(chan error, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer c.Close()
			done <- runScript(c, steps, S2C)
		}()
		c, err := net.Dial("tcp", p.Addr())
		if err != nil {
			p.Close()
			return nil, err
		}
		cerr := runScript(c, steps, C2S)
		c.Close()
		if serr := <-done; cerr == nil {
			cerr = serr
		}
		if cerr != nil {
			p.Close()
			return nil, fmt.Errorf("%s: %w", prof.class, cerr)
		}
	}
	return label(p.Close(), prof.class, group, false), nil
}

func runScript(c net.Conn, steps []step, me int) error {
	for _, s := range steps {
		if s.dir != me {
			total := 0
			for _, w := range s.writes {
				total += w
			}
			if _, err := io.CopyN(io.Discard, c, int64(total)); err != nil {
				return err
			}
			continue
		}
		time.Sleep(s.pause)
		for i, w := range s.writes {
			b := make([]byte, w)
			crand.Read(b)
			if i == 0 {
				for j := 0; j < s.text && j < w; j++ {
					b[j] = 0x20 + b[j]%95
				}
			}
			if _, err := c.Write(b); err != nil {
				return err
			}
		}
	}
	return nil
}
