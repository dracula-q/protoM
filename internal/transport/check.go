package transport

import (
	"encoding/binary"
	"io"
	"net"

	"protom/internal/mux"
)

// The check stream lets a user measure the path without any outside target. It
// is available only after authentication, and its sizes are capped.
const (
	checkMagic = "check.protom.invalid" // reserved by RFC 2606, never resolves
	checkMax   = 64 << 20
)

// CheckAddr returns the stream address of the check service.
func CheckAddr() mux.Addr { return mux.Addr{ATYP: 3, Host: checkMagic, Port: 9} }

// IsCheckAddr reports whether a stream asks for the check service.
func IsCheckAddr(a mux.Addr) bool { return a.ATYP == 3 && a.Host == checkMagic }

// CheckRequest encodes a request: the server first reads upload bytes, then sends
// download bytes, then closes.
func CheckRequest(download, upload int) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b[:4], uint32(download))
	binary.BigEndian.PutUint32(b[4:], uint32(upload))
	return b
}

func serveCheck() io.ReadWriteCloser {
	inner, outer := net.Pipe()
	go func() {
		defer inner.Close()
		var hdr [8]byte
		if _, err := io.ReadFull(inner, hdr[:]); err != nil {
			return
		}
		download := min(binary.BigEndian.Uint32(hdr[:4]), checkMax)
		upload := min(binary.BigEndian.Uint32(hdr[4:]), checkMax)
		if _, err := io.CopyN(io.Discard, inner, int64(upload)); err != nil {
			return
		}
		// Zeros: the tunnel encrypts them, so the wire sees noise anyway.
		chunk := make([]byte, 32<<10)
		for left := int(download); left > 0; {
			n := min(left, len(chunk))
			if _, err := inner.Write(chunk[:n]); err != nil {
				return
			}
			left -= n
		}
	}()
	return outer
}
