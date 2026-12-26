package netx

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	socks5Version      = 0x05
	socks5AuthNone     = 0x00
	socks5AuthUserPass = 0x02
	socks5AuthNoAccept = 0xFF
	socks5UserPassVer  = 0x01

	socks5CmdConnect      = 0x01
	socks5CmdUDPAssociate = 0x03

	SOCKS5ATYPIPv4   byte = 0x01
	SOCKS5ATYPDomain byte = 0x03
	SOCKS5ATYPIPv6   byte = 0x04

	// RFC 1928 reply codes.
	SOCKS5RepSucceeded        byte = 0x00
	SOCKS5RepGeneralFailure   byte = 0x01
	SOCKS5RepNotAllowed       byte = 0x02
	SOCKS5RepNetUnreachable   byte = 0x03
	SOCKS5RepHostUnreachable  byte = 0x04
	SOCKS5RepConnRefused      byte = 0x05
	SOCKS5RepTTLExpired       byte = 0x06
	SOCKS5RepCmdNotSupported  byte = 0x07
	SOCKS5RepATYPNotSupported byte = 0x08

	defaultSOCKS5Timeout = 15 * time.Second
)

// SOCKS5Endpoint is a validated outbound SOCKS5 proxy address with optional
// RFC 1929 username/password credentials.
type SOCKS5Endpoint struct {
	Addr     string // canonical host:port
	Username string
	Password string
}

// Redacted returns a log-safe representation of the endpoint without credentials.
func (e SOCKS5Endpoint) Redacted() string {
	if e.Addr == "" {
		return ""
	}
	if e.Username != "" || e.Password != "" {
		return "socks5://[redacted]@" + e.Addr
	}
	return e.Addr
}

// ParseSOCKS5Endpoint parses and strictly validates either "host:port"
// (e.g. "127.0.0.1:1080", "[::1]:1080") or "socks5://[user[:pass]@]host:port".
// Returned errors never echo credentials or the raw URL string.
func ParseSOCKS5Endpoint(raw string) (SOCKS5Endpoint, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return SOCKS5Endpoint{}, errors.New("socks5: empty endpoint")
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return SOCKS5Endpoint{}, errors.New("socks5: endpoint contains whitespace or control characters")
		}
	}

	var host, portStr, user, pass string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return SOCKS5Endpoint{}, errors.New("socks5: malformed proxy URL")
		}
		if !strings.EqualFold(u.Scheme, "socks5") {
			return SOCKS5Endpoint{}, fmt.Errorf("socks5: unsupported scheme %q (expected socks5:// or host:port)", u.Scheme)
		}
		if u.Path != "" && u.Path != "/" {
			return SOCKS5Endpoint{}, errors.New("socks5: proxy URL must not contain a path")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return SOCKS5Endpoint{}, errors.New("socks5: proxy URL must not contain query or fragment")
		}
		host = u.Hostname()
		portStr = u.Port()
		if u.User != nil {
			user = u.User.Username()
			pass, _ = u.User.Password()
			if len(user) > 255 || len(pass) > 255 {
				return SOCKS5Endpoint{}, errors.New("socks5: credentials exceed RFC 1929 255-byte limit")
			}
		}
	} else {
		if strings.ContainsAny(s, "@/\\?#") {
			return SOCKS5Endpoint{}, errors.New("socks5: invalid host:port syntax (use socks5://user:pass@host:port for auth)")
		}
		var err error
		host, portStr, err = net.SplitHostPort(s)
		if err != nil {
			return SOCKS5Endpoint{}, errors.New("socks5: expected host:port or socks5://[user:pass@]host:port")
		}
	}

	host = strings.TrimSpace(host)
	if host == "" {
		return SOCKS5Endpoint{}, errors.New("socks5: empty proxy host")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return SOCKS5Endpoint{}, errors.New("socks5: invalid proxy port (must be 1..65535)")
	}
	return SOCKS5Endpoint{
		Addr:     net.JoinHostPort(host, strconv.Itoa(port)),
		Username: user,
		Password: pass,
	}, nil
}

// SOCKS5ReplyError reports a non-zero RFC 1928 reply code from the proxy.
type SOCKS5ReplyError struct {
	Code byte
}

func (e *SOCKS5ReplyError) Error() string {
	switch e.Code {
	case SOCKS5RepGeneralFailure:
		return "socks5: general proxy failure"
	case SOCKS5RepNotAllowed:
		return "socks5: connection not allowed by proxy ruleset"
	case SOCKS5RepNetUnreachable:
		return "socks5: network unreachable"
	case SOCKS5RepHostUnreachable:
		return "socks5: host unreachable"
	case SOCKS5RepConnRefused:
		return "socks5: connection refused"
	case SOCKS5RepTTLExpired:
		return "socks5: TTL expired"
	case SOCKS5RepCmdNotSupported:
		return "socks5: command not supported"
	case SOCKS5RepATYPNotSupported:
		return "socks5: address type not supported"
	default:
		return fmt.Sprintf("socks5: proxy reply error 0x%02x", e.Code)
	}
}

// IsRefused reports whether the proxy reply corresponds to a refused/forbidden connection.
func (e *SOCKS5ReplyError) IsRefused() bool {
	return e != nil && (e.Code == SOCKS5RepConnRefused || e.Code == SOCKS5RepNotAllowed || e.Code == SOCKS5RepCmdNotSupported || e.Code == SOCKS5RepATYPNotSupported)
}

// IsUnreachable reports whether the proxy reply corresponds to an unreachable target.
func (e *SOCKS5ReplyError) IsUnreachable() bool {
	return e != nil && (e.Code == SOCKS5RepNetUnreachable || e.Code == SOCKS5RepHostUnreachable || e.Code == SOCKS5RepTTLExpired)
}

// AppendSOCKS5Addr appends an RFC 1928 ATYP + DST.ADDR + DST.PORT tuple to dst.
// If atyp is 0, it is inferred from host (IPv4 -> 0x01, IPv6 -> 0x04, domain -> 0x03).
func AppendSOCKS5Addr(dst []byte, atyp byte, host string, port uint16) ([]byte, error) {
	cleanHost := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(host), "["), "]")
	if atyp == 0 {
		if ip, err := netip.ParseAddr(cleanHost); err == nil {
			ip = ip.Unmap()
			if ip.Is4() {
				atyp = SOCKS5ATYPIPv4
			} else {
				atyp = SOCKS5ATYPIPv6
			}
		} else {
			atyp = SOCKS5ATYPDomain
		}
	}
	switch atyp {
	case SOCKS5ATYPIPv4:
		ip, err := netip.ParseAddr(cleanHost)
		if err != nil {
			return nil, errors.New("socks5: invalid IPv4 address")
		}
		ip = ip.Unmap()
		if !ip.Is4() {
			return nil, errors.New("socks5: expected IPv4 address")
		}
		a4 := ip.As4()
		dst = append(dst, SOCKS5ATYPIPv4)
		dst = append(dst, a4[:]...)
	case SOCKS5ATYPIPv6:
		ip, err := netip.ParseAddr(cleanHost)
		if err != nil {
			return nil, errors.New("socks5: invalid IPv6 address")
		}
		a16 := ip.As16()
		dst = append(dst, SOCKS5ATYPIPv6)
		dst = append(dst, a16[:]...)
	case SOCKS5ATYPDomain:
		if len(cleanHost) == 0 || len(cleanHost) > 255 {
			return nil, errors.New("socks5: invalid domain length")
		}
		dst = append(dst, SOCKS5ATYPDomain, byte(len(cleanHost)))
		dst = append(dst, cleanHost...)
	default:
		return nil, fmt.Errorf("socks5: unsupported address type 0x%02x", atyp)
	}
	return binary.BigEndian.AppendUint16(dst, port), nil
}

// ReadSOCKS5Addr reads an RFC 1928 ATYP + ADDR + PORT from r.
func ReadSOCKS5Addr(r io.Reader) (atyp byte, host string, ip netip.Addr, port uint16, err error) {
	var head [1]byte
	if _, err = io.ReadFull(r, head[:]); err != nil {
		return 0, "", netip.Addr{}, 0, err
	}
	atyp = head[0]
	switch atyp {
	case SOCKS5ATYPIPv4:
		var b [6]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return 0, "", netip.Addr{}, 0, err
		}
		ip = netip.AddrFrom4([4]byte(b[:4]))
		host = ip.String()
		port = binary.BigEndian.Uint16(b[4:6])
		return atyp, host, ip, port, nil
	case SOCKS5ATYPIPv6:
		var b [18]byte
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return 0, "", netip.Addr{}, 0, err
		}
		ip = netip.AddrFrom16([16]byte(b[:16])).Unmap()
		host = ip.String()
		port = binary.BigEndian.Uint16(b[16:18])
		return atyp, host, ip, port, nil
	case SOCKS5ATYPDomain:
		var lb [1]byte
		if _, err = io.ReadFull(r, lb[:]); err != nil {
			return 0, "", netip.Addr{}, 0, err
		}
		n := int(lb[0])
		if n == 0 {
			return 0, "", netip.Addr{}, 0, errors.New("socks5: empty domain in address")
		}
		buf := make([]byte, n+2)
		if _, err = io.ReadFull(r, buf); err != nil {
			return 0, "", netip.Addr{}, 0, err
		}
		host = string(buf[:n])
		port = binary.BigEndian.Uint16(buf[n : n+2])
		if parsed, perr := netip.ParseAddr(host); perr == nil {
			ip = parsed.Unmap()
		}
		return atyp, host, ip, port, nil
	default:
		return 0, "", netip.Addr{}, 0, fmt.Errorf("socks5: unknown address type 0x%02x", atyp)
	}
}

// EncodeSOCKS5UDPDatagram frames an RFC 1928 UDP request/reply datagram
// (RSV=0, FRAG=0, ATYP, DST.ADDR, DST.PORT, DATA).
func EncodeSOCKS5UDPDatagram(atyp byte, host string, port uint16, payload []byte) ([]byte, error) {
	buf := make([]byte, 3, 3+24+len(payload))
	// RSV (2 bytes) = 0x00, 0x00; FRAG (1 byte) = 0x00.
	var err error
	buf, err = AppendSOCKS5Addr(buf, atyp, host, port)
	if err != nil {
		return nil, err
	}
	buf = append(buf, payload...)
	return buf, nil
}

// ParseSOCKS5UDPHeader parses an RFC 1928 UDP datagram header and returns the
// source/destination address and remaining payload slice. Fragmented packets
// (FRAG != 0) are rejected with an error.
func ParseSOCKS5UDPHeader(pkt []byte) (atyp byte, host string, ip netip.Addr, port uint16, payload []byte, err error) {
	if len(pkt) < 4 {
		return 0, "", netip.Addr{}, 0, nil, errors.New("socks5: short UDP header")
	}
	if pkt[0] != 0 || pkt[1] != 0 {
		return 0, "", netip.Addr{}, 0, nil, errors.New("socks5: non-zero UDP RSV")
	}
	if pkt[2] != 0 {
		return 0, "", netip.Addr{}, 0, nil, errors.New("socks5: fragmented UDP datagrams are not supported")
	}
	atyp = pkt[3]
	off := 4
	switch atyp {
	case SOCKS5ATYPIPv4:
		if len(pkt) < off+6 {
			return 0, "", netip.Addr{}, 0, nil, errors.New("socks5: truncated IPv4 UDP header")
		}
		ip = netip.AddrFrom4([4]byte(pkt[off : off+4]))
		host = ip.String()
		port = binary.BigEndian.Uint16(pkt[off+4 : off+6])
		off += 6
	case SOCKS5ATYPIPv6:
		if len(pkt) < off+18 {
			return 0, "", netip.Addr{}, 0, nil, errors.New("socks5: truncated IPv6 UDP header")
		}
		ip = netip.AddrFrom16([16]byte(pkt[off : off+16])).Unmap()
		host = ip.String()
		port = binary.BigEndian.Uint16(pkt[off+16 : off+18])
		off += 18
	case SOCKS5ATYPDomain:
		if len(pkt) < off+1 {
			return 0, "", netip.Addr{}, 0, nil, errors.New("socks5: truncated domain UDP header")
		}
		n := int(pkt[off])
		off++
		if n == 0 || len(pkt) < off+n+2 {
			return 0, "", netip.Addr{}, 0, nil, errors.New("socks5: truncated domain in UDP header")
		}
		host = string(pkt[off : off+n])
		port = binary.BigEndian.Uint16(pkt[off+n : off+n+2])
		if parsed, perr := netip.ParseAddr(host); perr == nil {
			ip = parsed.Unmap()
		}
		off += n + 2
	default:
		return 0, "", netip.Addr{}, 0, nil, fmt.Errorf("socks5: unknown UDP address type 0x%02x", atyp)
	}
	return atyp, host, ip, port, pkt[off:], nil
}

func socks5Handshake(conn net.Conn, ep SOCKS5Endpoint) error {
	hasAuth := ep.Username != "" || ep.Password != ""
	var greeting []byte
	if hasAuth {
		greeting = []byte{socks5Version, 2, socks5AuthNone, socks5AuthUserPass}
	} else {
		greeting = []byte{socks5Version, 1, socks5AuthNone}
	}
	if _, err := conn.Write(greeting); err != nil {
		return err
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return err
	}
	if sel[0] != socks5Version {
		return fmt.Errorf("socks5: unexpected proxy version 0x%02x", sel[0])
	}
	switch sel[1] {
	case socks5AuthNone:
		return nil
	case socks5AuthUserPass:
		if !hasAuth {
			return errors.New("socks5: proxy requires username/password authentication")
		}
		buf := make([]byte, 0, 3+len(ep.Username)+len(ep.Password))
		buf = append(buf, socks5UserPassVer, byte(len(ep.Username)))
		buf = append(buf, ep.Username...)
		buf = append(buf, byte(len(ep.Password)))
		buf = append(buf, ep.Password...)
		if _, err := conn.Write(buf); err != nil {
			return err
		}
		var authReply [2]byte
		if _, err := io.ReadFull(conn, authReply[:]); err != nil {
			return err
		}
		if authReply[0] != socks5UserPassVer || authReply[1] != 0x00 {
			return errors.New("socks5: proxy username/password authentication rejected")
		}
		return nil
	case socks5AuthNoAccept:
		return errors.New("socks5: proxy rejected all authentication methods")
	default:
		return fmt.Errorf("socks5: unsupported auth method 0x%02x", sel[1])
	}
}

func computeHandshakeDeadline(ctx context.Context, timeout time.Duration) time.Time {
	if timeout <= 0 {
		timeout = defaultSOCKS5Timeout
	}
	d := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(d) {
		return ctxDeadline
	}
	return d
}

// DialContext opens a TCP stream to (atyp, targetHost, targetPort) via the
// SOCKS5 proxy using RFC 1928 CONNECT.
func (e SOCKS5Endpoint) DialContext(ctx context.Context, atyp byte, targetHost string, targetPort uint16, timeout time.Duration) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultSOCKS5Timeout
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", e.Addr)
	if err != nil {
		return nil, fmt.Errorf("socks5: dial proxy %s: %w", e.Addr, err)
	}

	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-stopWatch:
		}
	}()
	finishHandshake := func() {
		close(stopWatch)
		<-watchDone
	}

	_ = conn.SetDeadline(computeHandshakeDeadline(ctx, timeout))
	if err := socks5Handshake(conn, e); err != nil {
		finishHandshake()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}

	req := make([]byte, 0, 3+24)
	req = append(req, socks5Version, socks5CmdConnect, 0x00)
	req, err = AppendSOCKS5Addr(req, atyp, targetHost, targetPort)
	if err != nil {
		finishHandshake()
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		finishHandshake()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}

	var hdr [3]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		finishHandshake()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if hdr[0] != socks5Version {
		finishHandshake()
		_ = conn.Close()
		return nil, fmt.Errorf("socks5: unexpected reply version 0x%02x", hdr[0])
	}
	if hdr[1] != SOCKS5RepSucceeded {
		finishHandshake()
		_ = conn.Close()
		return nil, &SOCKS5ReplyError{Code: hdr[1]}
	}
	if _, _, _, _, err := ReadSOCKS5Addr(conn); err != nil {
		finishHandshake()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}

	finishHandshake()
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// SOCKS5UDPAssoc holds an active RFC 1928 UDP ASSOCIATE session: the TCP
// control connection that keeps the association alive and the local UDP socket
// exchanging framed datagrams with the proxy's UDP relay.
type SOCKS5UDPAssoc struct {
	ctrlConn  net.Conn
	udpConn   *net.UDPConn
	relayAddr *net.UDPAddr

	closeOnce sync.Once
	ctrlDone  chan struct{}
}

// AssociateUDP establishes an RFC 1928 UDP ASSOCIATE session with the proxy.
func (e SOCKS5Endpoint) AssociateUDP(ctx context.Context, timeout time.Duration) (*SOCKS5UDPAssoc, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = defaultSOCKS5Timeout
	}
	dialer := net.Dialer{Timeout: timeout}
	ctrlConn, err := dialer.DialContext(ctx, "tcp", e.Addr)
	if err != nil {
		return nil, fmt.Errorf("socks5: dial proxy %s for UDP ASSOCIATE: %w", e.Addr, err)
	}

	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = ctrlConn.SetDeadline(time.Now())
		case <-stopWatch:
		}
	}()
	finishHandshake := func() {
		close(stopWatch)
		<-watchDone
	}

	_ = ctrlConn.SetDeadline(computeHandshakeDeadline(ctx, timeout))
	if err := socks5Handshake(ctrlConn, e); err != nil {
		finishHandshake()
		_ = ctrlConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}

	// CMD = UDP ASSOCIATE (0x03), DST = 0.0.0.0:0.
	req := []byte{socks5Version, socks5CmdUDPAssociate, 0x00, SOCKS5ATYPIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := ctrlConn.Write(req); err != nil {
		finishHandshake()
		_ = ctrlConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}

	var hdr [3]byte
	if _, err := io.ReadFull(ctrlConn, hdr[:]); err != nil {
		finishHandshake()
		_ = ctrlConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if hdr[0] != socks5Version {
		finishHandshake()
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5: unexpected UDP ASSOCIATE reply version 0x%02x", hdr[0])
	}
	if hdr[1] != SOCKS5RepSucceeded {
		finishHandshake()
		_ = ctrlConn.Close()
		return nil, &SOCKS5ReplyError{Code: hdr[1]}
	}
	bndATYP, bndHost, bndIP, bndPort, err := ReadSOCKS5Addr(ctrlConn)
	if err != nil {
		finishHandshake()
		_ = ctrlConn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	finishHandshake()
	if err := ctx.Err(); err != nil {
		_ = ctrlConn.Close()
		return nil, err
	}
	_ = ctrlConn.SetDeadline(time.Time{})

	if bndPort == 0 {
		_ = ctrlConn.Close()
		return nil, errors.New("socks5: UDP ASSOCIATE returned port 0")
	}

	var relayAddr *net.UDPAddr
	if bndATYP == SOCKS5ATYPDomain && !bndIP.IsValid() {
		relayAddr, err = net.ResolveUDPAddr("udp", net.JoinHostPort(bndHost, strconv.Itoa(int(bndPort))))
		if err != nil {
			_ = ctrlConn.Close()
			return nil, fmt.Errorf("socks5: resolve UDP relay host: %w", err)
		}
	} else {
		ip := bndIP.Unmap()
		if !ip.IsValid() || ip.IsUnspecified() {
			if tcpRemote, ok := ctrlConn.RemoteAddr().(*net.TCPAddr); ok && tcpRemote.IP != nil {
				if parsed, ok := netip.AddrFromSlice(tcpRemote.IP); ok {
					ip = parsed.Unmap()
				}
			}
		}
		if !ip.IsValid() {
			_ = ctrlConn.Close()
			return nil, errors.New("socks5: invalid UDP relay address")
		}
		relayAddr = &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: int(bndPort)}
	}

	udpNet := "udp6"
	if relayAddr.IP.To4() != nil {
		udpNet = "udp4"
	}
	udpConn, err := net.ListenUDP(udpNet, nil)
	if err != nil {
		_ = ctrlConn.Close()
		return nil, fmt.Errorf("socks5: open local UDP socket for relay: %w", err)
	}

	assoc := &SOCKS5UDPAssoc{
		ctrlConn:  ctrlConn,
		udpConn:   udpConn,
		relayAddr: relayAddr,
		ctrlDone:  make(chan struct{}),
	}
	// RFC 1928: the UDP association terminates when the TCP control connection closes.
	go func() {
		defer close(assoc.ctrlDone)
		var scratch [16]byte
		for {
			if _, rerr := ctrlConn.Read(scratch[:]); rerr != nil {
				_ = udpConn.Close()
				return
			}
		}
	}()
	return assoc, nil
}

// WriteTo sends a framed RFC 1928 UDP datagram through the proxy's UDP relay.
func (a *SOCKS5UDPAssoc) WriteTo(atyp byte, host string, port uint16, payload []byte) error {
	frame, err := EncodeSOCKS5UDPDatagram(atyp, host, port, payload)
	if err != nil {
		return err
	}
	_, err = a.udpConn.WriteToUDP(frame, a.relayAddr)
	return err
}

// ReadFrom reads the next valid unfragmented RFC 1928 UDP reply datagram from
// the proxy's UDP relay. Malformed or fragmented packets are silently skipped.
func (a *SOCKS5UDPAssoc) ReadFrom(buf []byte) (atyp byte, host string, ip netip.Addr, port uint16, payload []byte, err error) {
	for {
		n, from, rerr := a.udpConn.ReadFromUDP(buf)
		if rerr != nil {
			return 0, "", netip.Addr{}, 0, nil, rerr
		}
		// Only the relay address returned by UDP ASSOCIATE may answer; drop
		// datagrams injected by any other local or network source.
		if from == nil || from.Port != a.relayAddr.Port || !from.IP.Equal(a.relayAddr.IP) {
			continue
		}
		atyp, host, ip, port, payload, perr := ParseSOCKS5UDPHeader(buf[:n])
		if perr != nil {
			continue
		}
		return atyp, host, ip, port, payload, nil
	}
}

// Close terminates the UDP association and waits for the TCP monitor goroutine.
func (a *SOCKS5UDPAssoc) Close() error {
	var err error
	a.closeOnce.Do(func() {
		err1 := a.ctrlConn.Close()
		err2 := a.udpConn.Close()
		<-a.ctrlDone
		if err1 != nil {
			err = err1
		} else {
			err = err2
		}
	})
	return err
}
