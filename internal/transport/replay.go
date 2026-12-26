package transport

import (
	"crypto/sha256"
	"encoding/binary"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dracula-q/protoM/internal/handshake"
)

const (
	// replayMaxEntries bounds the cache. A hello is valid for 20 minutes
	// (MaxClockSkew each way), so only about 55 handshakes per second,
	// sustained, could evict an entry while its hello can still be replayed.
	replayMaxEntries = 1 << 16

	// replayRetention is how long past its timestamp a hello is remembered.
	// A hello stops being valid after MaxClockSkew; the second MaxClockSkew
	// is a margin for the server's clock being stepped back.
	replayRetention = 2 * handshake.MaxClockSkew

	replayRecordSize = 8 + sha256.Size // expiry (Unix seconds, LE) + hash

	// replayCompactSlack is how many dead records the file may hold before
	// it is rewritten.
	replayCompactSlack = 4096
)

type replayHash [sha256.Size]byte

type replayEntry struct {
	hash   replayHash
	expiry int64
}

// replayCache remembers every accepted hello for as long as it can be valid.
// With a path set it survives restarts: a hello recorded on the wire cannot
// be replayed just because the server came back up. The file holds only
// hashes and expiry times, never user IDs or nonces.
type replayCache struct {
	mu    sync.Mutex
	max   int
	seen  map[replayHash]int64
	order []replayEntry // insertion order, for pruning

	path              string
	file              *os.File
	lockFile          *os.File
	fileRecs          int
	writeFail         bool // already logged, to avoid repeating it per handshake
	dirty             bool // partial/failed write; rewrite before trusting file alignment
	compactRetryAfter time.Time
}

// newReplayCache creates a cache, loading path if it is set and exists. An
// empty path keeps the cache in memory only.
func newReplayCache(max int, path string) (*replayCache, error) {
	rc := &replayCache{max: max, seen: make(map[replayHash]int64), path: path}
	if path == "" {
		return rc, nil
	}
	lockFile, err := acquireReplayLock(path)
	if err != nil {
		return nil, err
	}
	rc.lockFile = lockFile
	if err := rc.load(); err != nil {
		rc.Close()
		return nil, err
	}
	if err := rc.rewrite(); err != nil {
		rc.Close()
		return nil, err
	}
	return rc, nil
}

// isReplay implements handshake.IsReplayFunc.
func (rc *replayCache) isReplay(rep [32]byte, nonce [16]byte, user [8]byte, timestamp uint64) bool {
	h := sha256.New()
	h.Write(rep[:])
	h.Write(nonce[:])
	h.Write(user[:])
	var k replayHash
	h.Sum(k[:0])

	now := time.Now().Unix()
	expiry := int64(timestamp) + int64(replayRetention/time.Second)

	rc.mu.Lock()
	defer rc.mu.Unlock()
	if _, ok := rc.seen[k]; ok {
		return true
	}
	rc.prune(now)
	rc.add(k, expiry)
	rc.persist(k, expiry)
	return false
}

func (rc *replayCache) add(k replayHash, expiry int64) {
	if len(rc.order) >= rc.max {
		delete(rc.seen, rc.order[0].hash)
		rc.order = rc.order[1:]
	}
	rc.seen[k] = expiry
	rc.order = append(rc.order, replayEntry{k, expiry})
}

// prune drops expired entries from the front. Order is by arrival, and
// expiries of neighbours differ by at most the clock window, so an entry can
// outlive its expiry slightly, which is harmless.
func (rc *replayCache) prune(now int64) {
	for len(rc.order) > 0 && rc.order[0].expiry < now {
		delete(rc.seen, rc.order[0].hash)
		rc.order = rc.order[1:]
	}
}

// persist appends a record and flushes it before the server answers the
// hello. A failure must not take the server down, so it degrades to
// memory-only protection and logs once.
func (rc *replayCache) persist(k replayHash, expiry int64) {
	if rc.path == "" {
		return
	}
	now := time.Now()
	if rc.file == nil {
		if now.Before(rc.compactRetryAfter) {
			return
		}
		if err := rc.rewrite(); err != nil {
			rc.compactRetryAfter = now.Add(30 * time.Second)
			if !rc.writeFail {
				log.Printf("replay cache: %s: %v; replays after a restart are possible", rc.path, err)
				rc.writeFail = true
			}
			return
		}
		rc.writeFail = false
		return
	}
	var rec [replayRecordSize]byte
	binary.LittleEndian.PutUint64(rec[:8], uint64(expiry))
	copy(rec[8:], k[:])
	n, err := rc.file.Write(rec[:])
	if err == nil && n != len(rec) {
		err = os.ErrInvalid
	}
	if err == nil {
		err = rc.file.Sync()
	}
	if err != nil {
		rc.dirty = true
		if !rc.writeFail {
			log.Printf("replay cache: %s: %v; replays after a restart are possible", rc.path, err)
			rc.writeFail = true
		}
		if !now.Before(rc.compactRetryAfter) {
			if rerr := rc.rewrite(); rerr != nil {
				rc.compactRetryAfter = now.Add(30 * time.Second)
			} else {
				rc.writeFail = false
			}
		}
		return
	}
	rc.writeFail = false
	rc.fileRecs++
	if (rc.dirty || rc.fileRecs > 2*len(rc.order)+replayCompactSlack) && !now.Before(rc.compactRetryAfter) {
		if err := rc.rewrite(); err != nil {
			rc.compactRetryAfter = now.Add(30 * time.Second)
			log.Printf("replay cache: compacting %s: %v", rc.path, err)
		}
	}
}

// load reads live records from the file. A partial record at the end (a
// crash in the middle of a write) is ignored.
func (rc *replayCache) load() error {
	raw, err := os.ReadFile(rc.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	for ; len(raw) >= replayRecordSize; raw = raw[replayRecordSize:] {
		expiry := int64(binary.LittleEndian.Uint64(raw[:8]))
		if expiry < now {
			continue
		}
		var k replayHash
		copy(k[:], raw[8:replayRecordSize])
		if _, dup := rc.seen[k]; !dup {
			rc.add(k, expiry)
		}
	}
	return nil
}

// rewrite atomically replaces the file with the live entries and reopens it
// for appending.
func (rc *replayCache) rewrite() error {
	tmp, err := os.CreateTemp(filepath.Dir(rc.path), filepath.Base(rc.path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails harmlessly after the rename

	buf := make([]byte, 0, len(rc.order)*replayRecordSize)
	for _, e := range rc.order {
		buf = binary.LittleEndian.AppendUint64(buf, uint64(e.expiry))
		buf = append(buf, e.hash[:]...)
	}
	_, err = tmp.Write(buf)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	// Close the current append handle before Rename so replacement succeeds on
	// Windows (which rejects renaming over an open handle) and never leaves
	// rc.file pointing at an unlinked Unix inode if reopen fails.
	if rc.file != nil {
		_ = rc.file.Close()
		rc.file = nil
	}
	if err = os.Rename(tmp.Name(), rc.path); err != nil {
		// Best-effort reopen of the previous file so persistence can continue.
		if f, oerr := os.OpenFile(rc.path, os.O_WRONLY|os.O_APPEND, 0o600); oerr == nil {
			rc.file = f
		}
		return err
	}

	file, err := os.OpenFile(rc.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	rc.file = file
	rc.fileRecs = len(rc.order)
	rc.dirty = false
	rc.compactRetryAfter = time.Time{}
	return nil
}

// Close releases the cache file and its inter-process lock.
func (rc *replayCache) Close() error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	var err error
	if rc.file != nil {
		err = rc.file.Close()
		rc.file = nil
	}
	if rc.lockFile != nil {
		if lerr := rc.lockFile.Close(); err == nil {
			err = lerr
		}
		rc.lockFile = nil
	}
	return err
}
