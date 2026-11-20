package minidpi

import (
	crand "crypto/rand"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strconv"

	"protom/internal/aead"
	"protom/internal/frame"
	"protom/internal/mux"
)

// CaptureMuxNoise captures a different tunnel built from protoM's own session
// layer: the same multiplexer, flow control and application behaviour, but its
// own handshake shape and size ranges, and no key agreement. A classifier cannot
// win here on quirks of the simple simulators, only on what is really specific
// to protoM's generator. A third of its servers open with a printable prefix.
func CaptureMuxNoise(group string, conns int, seed uint64) ([]*Trace, error) {
	srv := rand.New(rand.NewPCG(seed, 0x6d7578))
	rng := rand.New(rand.NewPCG(seed, 0x706c616e))
	d, cp, params := noiseShape(srv)
	text := 0
	if srv.IntN(3) == 0 {
		text = 6 + srv.IntN(11)
	}
	hsC, hsS := 64+srv.IntN(900), 64+srv.IntN(900)

	backend, err := startBackend(nil)
	if err != nil {
		return nil, err
	}
	defer backend.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	p, err := newProxy(ln.Addr().String(), pathDelay)
	if err != nil {
		return nil, err
	}
	host, ps, _ := net.SplitHostPort(backend.Addr().String())
	port, _ := strconv.Atoi(ps)
	target := mux.Addr{ATYP: 1, Host: host, Port: uint16(port)}

	newCiphers := func(k1, k2 [32]byte) (*aead.Cipher, *aead.Cipher, error) {
		var base [aead.NonceSize]byte
		a, err := aead.New(k1[:], base)
		if err != nil {
			return nil, nil, err
		}
		b, err := aead.New(k2[:], base)
		return a, b, err
	}
	dialBackend := func(a mux.Addr) (io.ReadWriteCloser, error) {
		return net.Dial("tcp", net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))))
	}

	for i := 0; i < conns; i++ {
		var k1, k2 [32]byte
		crand.Read(k1[:])
		crand.Read(k2[:])
		cFlight, sFlight := hsC+rng.IntN(hsC), hsS+rng.IntN(hsS)

		serverDone := make(chan struct{})
		go func() {
			defer close(serverDone)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if _, err := io.CopyN(io.Discard, c, int64(cFlight)); err != nil {
				return
			}
			if err := writeNoise(c, sFlight, 0); err != nil {
				return
			}
			c2s, s2c, err := newCiphers(k1, k2)
			if err != nil {
				return
			}
			mc := mux.New(mux.Server, c, frame.NewSessionWriter(d, cp, s2c), frame.NewReader(d, c2s), params, mux.Options{Dial: dialBackend})
			mc.Start()
			<-mc.Dying()
		}()

		c, err := net.Dial("tcp", p.Addr())
		if err != nil {
			p.Close()
			return nil, err
		}
		if err := writeNoise(c, cFlight, text); err != nil {
			p.Close()
			return nil, err
		}
		if _, err := io.CopyN(io.Discard, c, int64(sFlight)); err != nil {
			p.Close()
			return nil, fmt.Errorf("mux-noise flight: %w", err)
		}
		c2s, s2c, err := newCiphers(k1, k2)
		if err != nil {
			p.Close()
			return nil, err
		}
		mc := mux.New(mux.Client, c, frame.NewSessionWriter(d, cp, c2s), frame.NewReader(d, s2c), params, mux.Options{})
		mc.Start()
		for _, e := range newPlan(rng) {
			// Same session layer, same use of it: the request rides with
			// the OPEN.
			st, err := mc.OpenWith(target, request(e))
			if err == nil {
				err = st.WaitReady()
			}
			if err == nil {
				_, err = io.CopyN(io.Discard, st, int64(e.resp))
				st.Close()
			}
			if err != nil {
				mc.Close()
				p.Close()
				return nil, fmt.Errorf("mux-noise session: %w", err)
			}
		}
		mc.Close()
		<-serverDone
	}
	return label(p.Close(), "sim-mux-real", group, false), nil
}

func writeNoise(w io.Writer, n, text int) error {
	b := make([]byte, n)
	crand.Read(b)
	for i := 0; i < text && i < n; i++ {
		b[i] = 0x20 + b[i]%95
	}
	_, err := w.Write(b)
	return err
}
