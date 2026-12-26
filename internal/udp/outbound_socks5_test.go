package udp

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dracula-q/protoM/internal/exitpolicy"
	"github.com/dracula-q/protoM/internal/mux"
	"github.com/dracula-q/protoM/internal/netx"
)

func startTestSOCKS5UDPRelay(t *testing.T, user, pass string, injectSpoofedReply *net.UDPAddr) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				var h [2]byte
				if _, err := io.ReadFull(c, h[:]); err != nil || h[0] != 0x05 {
					return
				}
				methods := make([]byte, int(h[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if user != "" || pass != "" {
					_, _ = c.Write([]byte{0x05, 0x02})
					var ah [2]byte
					if _, err := io.ReadFull(c, ah[:]); err != nil {
						return
					}
					ub := make([]byte, int(ah[1]))
					if _, err := io.ReadFull(c, ub); err != nil {
						return
					}
					var pl [1]byte
					if _, err := io.ReadFull(c, pl[:]); err != nil {
						return
					}
					pb := make([]byte, int(pl[0]))
					if _, err := io.ReadFull(c, pb); err != nil {
						return
					}
					if string(ub) != user || string(pb) != pass {
						_, _ = c.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = c.Write([]byte{0x01, 0x00})
				} else {
					_, _ = c.Write([]byte{0x05, 0x00})
				}
				var req [3]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || req[1] != 0x03 {
					return
				}
				if _, _, _, _, err := netx.ReadSOCKS5Addr(c); err != nil {
					return
				}
				relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if err != nil {
					return
				}
				defer relay.Close()
				out, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
				if err != nil {
					return
				}
				defer out.Close()

				port := uint16(relay.LocalAddr().(*net.UDPAddr).Port)
				rep := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
				binary.BigEndian.PutUint16(rep[8:10], port)
				if _, err := c.Write(rep); err != nil {
					return
				}

				var mu sync.Mutex
				var cliAddr *net.UDPAddr
				go func() {
					buf := make([]byte, 65535)
					for {
						n, src, err := out.ReadFromUDP(buf)
						if err != nil {
							return
						}
						mu.Lock()
						dst := cliAddr
						mu.Unlock()
						if dst == nil {
							continue
						}
						replySrc := src
						if injectSpoofedReply != nil {
							replySrc = injectSpoofedReply
						}
						frame, err := netx.EncodeSOCKS5UDPDatagram(netx.SOCKS5ATYPIPv4, replySrc.IP.String(), uint16(replySrc.Port), buf[:n])
						if err == nil {
							_, _ = relay.WriteToUDP(frame, dst)
						}
					}
				}()
				go func() {
					buf := make([]byte, 65535)
					for {
						n, src, err := relay.ReadFromUDP(buf)
						if err != nil {
							return
						}
						_, host, _, dport, payload, err := netx.ParseSOCKS5UDPHeader(buf[:n])
						if err != nil {
							continue
						}
						hits.Add(1)
						mu.Lock()
						cliAddr = src
						mu.Unlock()
						taddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, strconv.Itoa(int(dport))))
						if err == nil {
							_, _ = out.WriteToUDP(payload, taddr)
						}
					}
				}()
				var b [16]byte
				for {
					if _, err := c.Read(b[:]); err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), &hits
}

func TestUDPExitOutboundSOCKS5_AssociateAndSSRFPolicy(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, src, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], src)
		}
	}()
	echoPort := uint16(echo.LocalAddr().(*net.UDPAddr).Port)

	t.Run("tunnel_outbound_socks5_with_auth", func(t *testing.T) {
		proxyAddr, hits := startTestSOCKS5UDPRelay(t, "u1", "p1", nil)
		rwc, err := ServeTunnelWithOutbound(exitpolicy.New(true), "socks5://u1:p1@"+proxyAddr)
		if err != nil {
			t.Fatalf("ServeTunnelWithOutbound: %v", err)
		}
		defer rwc.Close()

		if err := writeTunnelFrame(rwc, mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: echoPort}, []byte("ping-socks5-udp")); err != nil {
			t.Fatalf("writeTunnelFrame: %v", err)
		}
		buf := make([]byte, 4096)
		src, got, err := readTunnelFrame(rwc, buf)
		if err != nil {
			t.Fatalf("readTunnelFrame: %v", err)
		}
		if string(got) != "ping-socks5-udp" || src.Port != echoPort {
			t.Fatalf("got (%+v, %q), want port=%d payload=ping-socks5-udp", src, string(got), echoPort)
		}
		if hits.Load() == 0 {
			t.Fatal("expected UDP ASSOCIATE relay to forward datagram")
		}
	})

	t.Run("allow_private_false_blocks_private_targets_before_relay", func(t *testing.T) {
		proxyAddr, hits := startTestSOCKS5UDPRelay(t, "", "", nil)
		ep, err := netx.ParseSOCKS5Endpoint(proxyAddr)
		if err != nil {
			t.Fatal(err)
		}
		gotReply := make(chan []byte, 1)
		e, err := newExit(exitpolicy.New(false), defaultResolver, &ep, func(_ mux.Addr, p []byte) {
			gotReply <- append([]byte(nil), p...)
		})
		if err != nil {
			t.Fatalf("newExit: %v", err)
		}
		defer e.close()

		e.send(mux.Addr{ATYP: 1, Host: "127.0.0.1", Port: echoPort}, []byte("blocked-loopback"))
		e.send(mux.Addr{ATYP: 1, Host: "10.0.0.1", Port: 53}, []byte("blocked-rfc1918"))
		e.send(mux.Addr{ATYP: 3, Host: "localhost", Port: echoPort}, []byte("blocked-localhost"))
		time.Sleep(100 * time.Millisecond)

		if hits.Load() != 0 {
			t.Fatalf("SSRF violation: SOCKS5 UDP relay received %d packets for private targets", hits.Load())
		}
		select {
		case p := <-gotReply:
			t.Fatalf("unexpected reply %q for blocked target", string(p))
		default:
		}
	})
}
