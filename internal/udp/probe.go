package udp

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// Size probes fit their sequence, requested reply size and return-path token
// even with the maximum starting prefix. Sizes exclude the UDP and IP headers.
const SmallProbe = 80
const probeHeader = 8 + 2 + 16

type probePeer struct {
	mu    sync.Mutex
	addr  netip.AddrPort
	token [16]byte
}

func (sess *session) sizeReply(request []byte, from netip.AddrPort) []byte {
	if len(request) != probeHeader {
		return nil
	}
	size := int(binary.BigEndian.Uint16(request[8:10]))
	if size < SmallProbe || size > padMTU {
		return nil
	}
	p := &sess.probePeer
	p.mu.Lock()
	if p.addr != from {
		p.addr = from
		rand.Read(p.token[:])
	}
	token := p.token
	p.mu.Unlock()
	// Only a peer that received our small reply at this address and port can
	// request a larger datagram. Refresh the token after a port change.
	if subtle.ConstantTimeCompare(request[10:], token[:]) != 1 {
		size = SmallProbe
	}
	copy(request[10:], token[:])
	return sess.send.sealSize(typeSizeReply, request, size)
}

type sizeReply struct {
	seq   uint64
	size  int
	token [16]byte
}

// ProbeSize sends an exact-size direct UDP datagram and counts only its matching
// reply at the requested size. Ordinary pongs and late replies cannot count.
func (a *Assoc) ProbeSize(upload, download int, wait time.Duration) (bool, error) {
	a.sizeMu.Lock()
	defer a.sizeMu.Unlock()
	if upload < SmallProbe || upload > padMTU || download < SmallProbe || download > padMTU {
		return false, ErrBadPacket
	}
	if a.UsesTunnel() {
		return false, ErrLost
	}
	for attempt := 0; attempt < 2; attempt++ {
		a.sizeSeq++
		var request [probeHeader]byte
		binary.BigEndian.PutUint64(request[:], a.sizeSeq)
		binary.BigEndian.PutUint16(request[8:], uint16(download))
		copy(request[10:], a.sizeToken[:])
		if err := a.write(a.send.sealSize(typeSizeProbe, request[:], upload)); err != nil {
			if errors.Is(err, syscall.EMSGSIZE) {
				return false, nil
			}
			return false, err
		}
		timer := time.NewTimer(wait)
	waitReply:
		for {
			select {
			case <-a.done:
				timer.Stop()
				return false, ErrClosed
			case <-timer.C:
				return false, nil
			case r := <-a.sizeReplies:
				if r.seq != a.sizeSeq {
					continue
				}
				timer.Stop()
				oldToken := a.sizeToken
				a.sizeToken = r.token
				if r.size == download {
					return true, nil
				}
				if r.size == SmallProbe && r.token != oldToken {
					timer.Stop()
					break waitReply
				}
				return false, nil
			}
		}
	}
	return false, nil
}
