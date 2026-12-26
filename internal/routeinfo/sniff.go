// Package routeinfo extracts routing hints without changing the destination.
package routeinfo

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
)

const MaxSniffBytes = 16 << 10

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("HEAD "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
	[]byte("TRACE "),
}

// Host attempts to extract a domain name from either a TLS ClientHello SNI
// extension or an HTTP/1.x Host header. needMore is true when data looks like a
// partial TLS ClientHello or HTTP request header and more bytes may yield a host.
func Host(data []byte) (host string, needMore bool) {
	if len(data) == 0 {
		return "", true
	}
	if data[0] == 0x16 {
		return sniffTLSSNI(data)
	}
	return sniffHTTPHost(data)
}

// sniffTLSSNI parses a TLS plaintext Handshake record containing a ClientHello
// and extracts the SNI host_name extension (RFC 6066 §3).
func sniffTLSSNI(data []byte) (string, bool) {
	if len(data) < 5 {
		if len(data) >= 2 && data[1] != 0x03 {
			return "", false
		}
		return "", true
	}
	if data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recLen <= 0 || recLen > 16384 {
		return "", false
	}
	fullRecord := len(data) >= 5+recLen
	payload := data[5:]
	if len(payload) > recLen {
		payload = payload[:recLen]
	}

	// Handshake header: type (1) + length (3)
	if len(payload) < 4 {
		return "", !fullRecord
	}
	if payload[0] != 0x01 { // ClientHello
		return "", false
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if hsLen <= 0 || hsLen > 16384 {
		return "", false
	}
	body := payload[4:]
	if len(body) > hsLen {
		body = body[:hsLen]
	}

	// client_version (2) + random (32)
	off := 34
	if len(body) < off+1 {
		return "", !fullRecord
	}
	// session_id
	sidLen := int(body[off])
	off += 1 + sidLen
	if len(body) < off+2 {
		return "", !fullRecord
	}
	// cipher_suites
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2 + csLen
	if len(body) < off+1 {
		return "", !fullRecord
	}
	// compression_methods
	cmLen := int(body[off])
	off += 1 + cmLen
	if len(body) < off+2 {
		if fullRecord && len(body) == off {
			return "", false // valid ClientHello with no extensions
		}
		return "", !fullRecord
	}
	// extensions
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	extEnd := off + extTotal
	if extEnd > len(body) {
		extEnd = len(body)
	}

	for off+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[off : off+2])
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+extLen > extEnd {
			return "", !fullRecord
		}
		if extType == 0x0000 { // server_name (SNI)
			sni := body[off : off+extLen]
			if len(sni) < 2 {
				return "", false
			}
			listLen := int(binary.BigEndian.Uint16(sni[0:2]))
			if 2+listLen > len(sni) {
				return "", false
			}
			pos := 2
			end := 2 + listLen
			for pos+3 <= end {
				nameType := sni[pos]
				nameLen := int(binary.BigEndian.Uint16(sni[pos+1 : pos+3]))
				pos += 3
				if pos+nameLen > end {
					return "", false
				}
				if nameType == 0x00 { // host_name
					if h := normalizeSniffedDomain(string(sni[pos : pos+nameLen])); h != "" {
						return h, false
					}
					return "", false
				}
				pos += nameLen
			}
			return "", false
		}
		off += extLen
	}
	if !fullRecord {
		return "", true
	}
	return "", false
}

// sniffHTTPHost extracts the Host header domain from an HTTP/1.x request head.
func sniffHTTPHost(data []byte) (string, bool) {
	matchedMethod := false
	maybeMethod := false
	for _, m := range httpMethods {
		if len(data) >= len(m) {
			if bytes.HasPrefix(data, m) {
				matchedMethod = true
				break
			}
		} else if bytes.HasPrefix(m, data) {
			maybeMethod = true
		}
	}
	if !matchedMethod {
		return "", maybeMethod
	}

	// Scan header lines after request line.
	rest := data
	nl := bytes.IndexByte(rest, '\n')
	if nl < 0 {
		return "", len(data) < MaxSniffBytes
	}
	rest = rest[nl+1:]

	for len(rest) > 0 {
		idx := bytes.IndexByte(rest, '\n')
		var line []byte
		if idx < 0 {
			line = rest
			rest = nil
		} else {
			line = rest[:idx]
			rest = rest[idx+1:]
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) == 0 {
			// Reached end of HTTP headers without finding a valid domain Host header.
			return "", false
		}
		if len(line) >= 5 && strings.EqualFold(string(line[:5]), "host:") {
			if idx < 0 {
				// Host line itself may be truncated at packet boundary.
				return "", len(data) < MaxSniffBytes
			}
			val := strings.TrimSpace(string(line[5:]))
			if h := extractHostDomain(val); h != "" {
				return h, false
			}
			return "", false
		}
	}
	return "", len(data) < MaxSniffBytes
}

func extractHostDomain(hostHeader string) string {
	hostHeader = strings.TrimSpace(hostHeader)
	if hostHeader == "" {
		return ""
	}
	host := hostHeader
	if strings.HasPrefix(hostHeader, "[") {
		// Bracketed IPv6 literal (with or without port) is not a domain name.
		return ""
	}
	if h, _, err := net.SplitHostPort(hostHeader); err == nil {
		host = h
	}
	return normalizeSniffedDomain(host)
}

func normalizeSniffedDomain(raw string) string {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if s == "" || len(s) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "" // IP literal, not a domain name
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'
		if !ok {
			return ""
		}
	}
	if s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return ""
	}
	return s
}
