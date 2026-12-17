package profiles

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"protom/internal/config"
)

// SchemaVersion is the on-disk metadata schema version for profiles.json.
const SchemaVersion = 1

var (
	// ErrProfileNotFound is returned when no profile matches the requested ID.
	ErrProfileNotFound = errors.New("profiles: profile not found")
	// ErrSchemaUnsupported is returned when profiles.json uses an unknown future version.
	ErrSchemaUnsupported = errors.New("profiles: unsupported schema version")
)

// ModeDefaults stores non-secret per-profile default startup preferences.
type ModeDefaults struct {
	DefaultMode         string `json:"default_mode,omitempty"`
	AllowExternalListen bool   `json:"allow_external_listen,omitempty"`
	AllowEmptySOCKS5    bool   `json:"allow_empty_socks5,omitempty"`
}

// ProfileMeta is the non-secret metadata persisted in profiles.json.
type ProfileMeta struct {
	ID           string       `json:"id"`
	Name         string       `json:"name"`
	ServerCount  int          `json:"server_count"`
	ServerNames  []string     `json:"server_names"`
	ModeDefaults ModeDefaults `json:"mode_defaults"`
	HasAuth      bool         `json:"has_auth"`
	SecretRef    string       `json:"secret_ref"`
	SecretVer    uint64       `json:"secret_ver"`
	BlobFile     string       `json:"blob_file,omitempty"`
	CreatedAt    time.Time    `json:"created_at"`
	UpdatedAt    time.Time    `json:"updated_at"`
}

// LoadedProfile holds both non-secret metadata and the decrypted client config.
type LoadedProfile struct {
	Meta    ProfileMeta
	Config  *config.Client
	Servers []config.Link
}

type indexFile struct {
	SchemaVersion int           `json:"schema_version"`
	Profiles      []ProfileMeta `json:"profiles"`
}

// StoreOptions configures an encrypted profile Store.
type StoreOptions struct {
	// Dir is the directory holding profiles.json and encrypted profile blobs.
	// Ignored when running in explicit in-memory-only mode.
	Dir string
	// Backend overrides OS secret store discovery (e.g. Android Keystore bridge
	// or tests). When nil, DefaultSecretBackend(Dir) is probed.
	Backend SecretBackend
	// AllowInMemoryOnly opts into volatile in-memory storage when the OS secret
	// store is unavailable. Store NEVER silently falls back to plaintext files.
	AllowInMemoryOnly bool

	// test hook: if non-nil, invoked right before atomically writing profiles.json.
	beforeIndexWrite func(indexPath string, data []byte) error
}

// Store manages encrypted protoM profiles and non-secret metadata.
type Store struct {
	mu               sync.RWMutex
	dir              string
	backend          SecretBackend
	inMemoryOnly     bool
	index            indexFile
	memBlobs         map[string][]byte // used when inMemoryOnly or !backend.Persistent()
	beforeIndexWrite func(indexPath string, data []byte) error
}

// OpenStore initializes a profile Store, loading existing metadata if present.
func OpenStore(opts StoreOptions) (*Store, error) {
	backend := opts.Backend
	inMemOnly := false
	if backend == nil {
		b, err := DefaultSecretBackend(opts.Dir)
		if err != nil {
			if !opts.AllowInMemoryOnly {
				return nil, err
			}
			backend = NewMemorySecretBackend()
			inMemOnly = true
		} else {
			backend = b
		}
	} else if !backend.Persistent() {
		inMemOnly = true
	}

	if !inMemOnly && opts.Dir == "" {
		return nil, errors.New("profiles: store directory is required for persistent backend")
	}

	s := &Store{
		dir:              opts.Dir,
		backend:          backend,
		inMemoryOnly:     inMemOnly,
		index:            indexFile{SchemaVersion: SchemaVersion},
		memBlobs:         make(map[string][]byte),
		beforeIndexWrite: opts.beforeIndexWrite,
	}

	if !inMemOnly {
		if err := os.MkdirAll(filepath.Join(opts.Dir, "blobs"), 0o700); err != nil {
			return nil, fmt.Errorf("profiles: create store dir: %w", err)
		}
		if err := s.loadIndexLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// InMemoryOnly reports whether the store is running in volatile memory-only
// mode (for example, because the OS secret store was unavailable and the user
// explicitly opted into memory-only mode).
func (s *Store) InMemoryOnly() bool { return s.inMemoryOnly }

// BackendName returns the active SecretBackend's name.
func (s *Store) BackendName() string { return s.backend.Name() }

// IndexPath returns the path to profiles.json (empty in memory-only mode).
func (s *Store) IndexPath() string {
	if s.inMemoryOnly {
		return ""
	}
	return filepath.Join(s.dir, "profiles.json")
}

// List returns a copy of all stored profile metadata entries.
func (s *Store) List() []ProfileMeta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ProfileMeta, len(s.index.Profiles))
	for i, p := range s.index.Profiles {
		p.ServerNames = slices.Clone(p.ServerNames)
		out[i] = p
	}
	return out
}

// GetMeta returns metadata for a single profile ID without decrypting secrets.
func (s *Store) GetMeta(id string) (ProfileMeta, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.index.Profiles {
		if p.ID == id {
			p.ServerNames = slices.Clone(p.ServerNames)
			return p, nil
		}
	}
	return ProfileMeta{}, ErrProfileNotFound
}

// ImportAndSave validates raw profile data in memory, encrypts the whole
// profile with a fresh 32-byte XChaCha20-Poly1305 key stored in SecretBackend,
// writes the encrypted blob, and atomically updates profiles.json.
func (s *Store) ImportAndSave(raw []byte, opts ImportOptions, defaults ModeDefaults) (ProfileMeta, error) {
	imported, err := ImportRaw(raw, opts)
	if err != nil {
		return ProfileMeta{}, err
	}
	defaults.AllowExternalListen = defaults.AllowExternalListen || opts.AllowExternalListen
	defaults.AllowEmptySOCKS5 = defaults.AllowEmptySOCKS5 || opts.AllowEmptySOCKS5

	id, err := newProfileID()
	if err != nil {
		return ProfileMeta{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	ver := uint64(1)
	secretRef := formatSecretRef(id, ver)
	blobFile := formatBlobFile(id, ver)

	ciphertext, key, err := encryptProfileBlob(SchemaVersion, id, secretRef, imported.Canonical)
	if err != nil {
		return ProfileMeta{}, err
	}
	defer clear(key)

	if err := s.writeBlobLocked(blobFile, ciphertext); err != nil {
		return ProfileMeta{}, err
	}
	if err := s.backend.Set(secretRef, key); err != nil {
		s.removeBlobLocked(blobFile)
		return ProfileMeta{}, fmt.Errorf("profiles: store secret: %w", err)
	}

	meta := ProfileMeta{
		ID:           id,
		Name:         imported.Name,
		ServerCount:  len(imported.Servers),
		ServerNames:  slices.Clone(imported.ServerNames),
		ModeDefaults: defaults,
		HasAuth:      imported.HasAuth,
		SecretRef:    secretRef,
		SecretVer:    ver,
		BlobFile:     blobFile,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	next := s.cloneIndexLocked()
	next.Profiles = append(next.Profiles, meta)
	if err := s.commitIndexLocked(next); err != nil {
		_ = s.backend.Delete(secretRef)
		s.removeBlobLocked(blobFile)
		return ProfileMeta{}, err
	}
	s.index = next
	meta.ServerNames = slices.Clone(meta.ServerNames)
	return meta, nil
}

// Update validates replacement profile data, writes a new secret version
// (ref_vN+1) and encrypted blob, atomically replaces profiles.json, and only
// then deletes the previous secret version and blob. If any step fails before
// the metadata rename commits, the previous profile remains intact and openable.
func (s *Store) Update(id string, raw []byte, opts ImportOptions, defaults *ModeDefaults) (ProfileMeta, error) {
	imported, err := ImportRaw(raw, opts)
	if err != nil {
		return ProfileMeta{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i, p := range s.index.Profiles {
		if p.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ProfileMeta{}, ErrProfileNotFound
	}

	prev := s.index.Profiles[idx]
	nextVer := prev.SecretVer + 1
	if nextVer == 0 {
		nextVer = 1
	}
	newSecretRef := formatSecretRef(id, nextVer)
	newBlobFile := formatBlobFile(id, nextVer)

	ciphertext, key, err := encryptProfileBlob(SchemaVersion, id, newSecretRef, imported.Canonical)
	if err != nil {
		return ProfileMeta{}, err
	}
	defer clear(key)

	if err := s.writeBlobLocked(newBlobFile, ciphertext); err != nil {
		return ProfileMeta{}, err
	}
	if err := s.backend.Set(newSecretRef, key); err != nil {
		s.removeBlobLocked(newBlobFile)
		return ProfileMeta{}, fmt.Errorf("profiles: store secret: %w", err)
	}

	md := prev.ModeDefaults
	if defaults != nil {
		md = *defaults
	}
	md.AllowExternalListen = md.AllowExternalListen || opts.AllowExternalListen
	md.AllowEmptySOCKS5 = md.AllowEmptySOCKS5 || opts.AllowEmptySOCKS5

	name := imported.Name
	if opts.Name == "" && prev.Name != "" {
		name = prev.Name
	}

	updated := ProfileMeta{
		ID:           prev.ID,
		Name:         name,
		ServerCount:  len(imported.Servers),
		ServerNames:  slices.Clone(imported.ServerNames),
		ModeDefaults: md,
		HasAuth:      imported.HasAuth,
		SecretRef:    newSecretRef,
		SecretVer:    nextVer,
		BlobFile:     newBlobFile,
		CreatedAt:    prev.CreatedAt,
		UpdatedAt:    time.Now().UTC(),
	}

	next := s.cloneIndexLocked()
	next.Profiles[idx] = updated
	if err := s.commitIndexLocked(next); err != nil {
		// Roll back only the newly written version; previous secret and blob remain intact.
		_ = s.backend.Delete(newSecretRef)
		s.removeBlobLocked(newBlobFile)
		return ProfileMeta{}, err
	}
	s.index = next

	// Only after profiles.json is durably replaced, clean up the old secret & blob.
	_ = s.backend.Delete(prev.SecretRef)
	s.removeBlobLocked(prev.BlobFile)

	updated.ServerNames = slices.Clone(updated.ServerNames)
	return updated, nil
}

// Load decrypts and validates a stored profile by ID.
func (s *Store) Load(id string) (*LoadedProfile, error) {
	s.mu.RLock()
	var meta ProfileMeta
	found := false
	for _, p := range s.index.Profiles {
		if p.ID == id {
			meta = p
			meta.ServerNames = slices.Clone(p.ServerNames)
			found = true
			break
		}
	}
	if !found {
		s.mu.RUnlock()
		return nil, ErrProfileNotFound
	}
	ciphertext, err := s.readBlobLocked(meta.BlobFile)
	s.mu.RUnlock()
	if err != nil {
		return nil, fmt.Errorf("profiles: read encrypted blob: %w", err)
	}

	key, err := s.backend.Get(meta.SecretRef)
	if err != nil {
		return nil, fmt.Errorf("profiles: fetch secret: %w", err)
	}
	defer clear(key)

	plain, err := decryptProfileBlob(SchemaVersion, meta.ID, meta.SecretRef, key, ciphertext)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	var cfg *config.Client
	if meta.ModeDefaults.AllowEmptySOCKS5 {
		cfg, err = config.ParseClientJSONWithOptions(plain, false)
	} else {
		cfg, err = config.ParseClientJSON(plain)
	}
	if err != nil {
		return nil, classifyConfigError(err, nil)
	}
	servers, err := cfg.Servers()
	if err != nil {
		return nil, classifyConfigError(err, cfg)
	}
	return &LoadedProfile{
		Meta:    meta,
		Config:  cfg,
		Servers: servers,
	}, nil
}

// Delete removes a profile from profiles.json and deletes its key and encrypted blob.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i, p := range s.index.Profiles {
		if p.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return ErrProfileNotFound
	}
	removed := s.index.Profiles[idx]
	next := s.cloneIndexLocked()
	next.Profiles = append(next.Profiles[:idx], next.Profiles[idx+1:]...)
	if err := s.commitIndexLocked(next); err != nil {
		return err
	}
	s.index = next

	errSecret := s.backend.Delete(removed.SecretRef)
	s.removeBlobLocked(removed.BlobFile)
	if errSecret != nil {
		return fmt.Errorf("profiles: delete secret: %w", errSecret)
	}
	return nil
}

func (s *Store) loadIndexLocked() error {
	raw, err := os.ReadFile(s.IndexPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.index = indexFile{SchemaVersion: SchemaVersion}
			return nil
		}
		return fmt.Errorf("profiles: read index: %w", err)
	}
	var idx indexFile
	if err := json.Unmarshal(raw, &idx); err != nil {
		return fmt.Errorf("profiles: parse index: %w", err)
	}
	if idx.SchemaVersion == 0 {
		idx.SchemaVersion = SchemaVersion
	}
	if idx.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: got %d, want %d", ErrSchemaUnsupported, idx.SchemaVersion, SchemaVersion)
	}
	s.index = idx
	return nil
}

func (s *Store) cloneIndexLocked() indexFile {
	cp := indexFile{
		SchemaVersion: SchemaVersion,
		Profiles:      make([]ProfileMeta, len(s.index.Profiles)),
	}
	for i, p := range s.index.Profiles {
		p.ServerNames = slices.Clone(p.ServerNames)
		cp.Profiles[i] = p
	}
	return cp
}

func (s *Store) commitIndexLocked(next indexFile) error {
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return fmt.Errorf("profiles: encode index: %w", err)
	}
	data = append(data, '\n')
	if s.beforeIndexWrite != nil {
		if err := s.beforeIndexWrite(s.IndexPath(), data); err != nil {
			return err
		}
	}
	if s.inMemoryOnly {
		return nil
	}
	return writeFileAtomic(s.IndexPath(), data, 0o600)
}

func (s *Store) writeBlobLocked(blobFile string, data []byte) error {
	if s.inMemoryOnly {
		cp := make([]byte, len(data))
		copy(cp, data)
		s.memBlobs[blobFile] = cp
		return nil
	}
	path := filepath.Join(s.dir, "blobs", blobFile)
	return writeFileAtomic(path, data, 0o600)
}

func (s *Store) readBlobLocked(blobFile string) ([]byte, error) {
	if s.inMemoryOnly {
		b, ok := s.memBlobs[blobFile]
		if !ok {
			return nil, os.ErrNotExist
		}
		cp := make([]byte, len(b))
		copy(cp, b)
		return cp, nil
	}
	return os.ReadFile(filepath.Join(s.dir, "blobs", blobFile))
}

func (s *Store) removeBlobLocked(blobFile string) {
	if blobFile == "" {
		return
	}
	if s.inMemoryOnly {
		if b, ok := s.memBlobs[blobFile]; ok {
			clear(b)
			delete(s.memBlobs, blobFile)
		}
		return
	}
	_ = os.Remove(filepath.Join(s.dir, "blobs", blobFile))
}

func encryptProfileBlob(schemaVer int, id, secretRef string, plain []byte) (ciphertext, key []byte, err error) {
	key = make([]byte, chacha20poly1305.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		clear(key)
		return nil, nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		clear(key)
		return nil, nil, err
	}
	aad := profileAAD(schemaVer, id, secretRef)
	out := make([]byte, len(nonce), len(nonce)+len(plain)+aead.Overhead())
	copy(out, nonce)
	out = aead.Seal(out, nonce, plain, aad)
	return out, key, nil
}

func decryptProfileBlob(schemaVer int, id, secretRef string, key, ciphertext []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, errors.New("profiles: invalid key size")
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < chacha20poly1305.NonceSizeX+aead.Overhead() {
		return nil, errors.New("profiles: encrypted blob is truncated")
	}
	nonce := ciphertext[:chacha20poly1305.NonceSizeX]
	body := ciphertext[chacha20poly1305.NonceSizeX:]
	plain, err := aead.Open(nil, nonce, body, profileAAD(schemaVer, id, secretRef))
	if err != nil {
		return nil, errors.New("profiles: failed to decrypt profile blob")
	}
	return plain, nil
}

func profileAAD(schemaVer int, id, secretRef string) []byte {
	return []byte(fmt.Sprintf("protom-profile:v%d:%s:%s", schemaVer, id, secretRef))
}

func newProfileID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	// RFC 4122 UUID v4 format.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func formatSecretRef(id string, ver uint64) string {
	return fmt.Sprintf("protom_%s_v%d", id, ver)
}

func formatBlobFile(id string, ver uint64) string {
	return fmt.Sprintf("%s_v%d.enc", id, ver)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".protom-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
