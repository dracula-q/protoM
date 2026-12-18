package profiles

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
	// ErrProfileConflict is returned when Update or Delete detects that the
	// target profile was concurrently modified since this Store last observed it.
	ErrProfileConflict = errors.New("profiles: profile was modified concurrently")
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
	ID             string       `json:"id"`
	Name           string       `json:"name"`
	SubscriptionID string       `json:"subscription_id,omitempty"`
	ServerCount    int          `json:"server_count"`
	ServerNames    []string     `json:"server_names"`
	ModeDefaults   ModeDefaults `json:"mode_defaults"`
	HasAuth        bool         `json:"has_auth"`
	SecretRef      string       `json:"secret_ref"`
	SecretVer      uint64       `json:"secret_ver"`
	BlobFile       string       `json:"blob_file,omitempty"`
	CreatedAt      time.Time    `json:"created_at"`
	UpdatedAt      time.Time    `json:"updated_at"`
}

// LoadedProfile holds both non-secret metadata and the decrypted client config.
type LoadedProfile struct {
	Meta    ProfileMeta
	Config  *config.Client
	Servers []config.Link
}

type indexFile struct {
	SchemaVersion int           `json:"schema_version"`
	Revision      uint64        `json:"revision,omitempty"`
	Profiles      []ProfileMeta `json:"profiles"`
}

// StoreOptions configures an encrypted profile Store.
type StoreOptions struct {
	// Dir is the directory holding profiles.json and encrypted profile blobs.
	// Ignored when running in explicit in-memory-only mode.
	Dir string
	// Backend overrides OS secret store discovery (e.g. Android Keystore bridge
	// or tests). When nil, DefaultSecretBackend(Dir) is probed unless MemoryOnly is true.
	Backend SecretBackend
	// AllowInMemoryOnly opts into volatile in-memory storage when the OS secret
	// store is unavailable. Store NEVER silently falls back to plaintext files.
	AllowInMemoryOnly bool
	// MemoryOnly forces volatile in-memory storage regardless of whether Backend
	// or an OS secret store is persistent. Nothing is read from or written to Dir.
	MemoryOnly bool

	// test hook: if non-nil, invoked right before atomically writing profiles.json.
	beforeIndexWrite func(indexPath string, data []byte) error
}

// Store manages encrypted protoM profiles and non-secret metadata.
type Store struct {
	mu               sync.Mutex
	dir              string
	backend          SecretBackend
	inMemoryOnly     bool
	index            indexFile
	lastIndexRaw     []byte
	memBlobs         map[string][]byte // used when inMemoryOnly or !backend.Persistent()
	beforeIndexWrite func(indexPath string, data []byte) error
}

// OpenStore initializes a profile Store, loading existing metadata if present.
func OpenStore(opts StoreOptions) (*Store, error) {
	var backend SecretBackend
	inMemOnly := false
	if opts.MemoryOnly {
		backend = NewMemorySecretBackend()
		inMemOnly = true
	} else if opts.Backend == nil {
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
	} else {
		backend = opts.Backend
		if !backend.Persistent() {
			inMemOnly = true
		}
	}

	dir := opts.Dir
	if inMemOnly {
		dir = ""
	} else if dir == "" {
		return nil, errors.New("profiles: store directory is required for persistent backend")
	}

	s := &Store{
		dir:              dir,
		backend:          backend,
		inMemoryOnly:     inMemOnly,
		index:            indexFile{SchemaVersion: SchemaVersion},
		memBlobs:         make(map[string][]byte),
		beforeIndexWrite: opts.beforeIndexWrite,
	}

	if !inMemOnly {
		if _, statErr := os.Stat(dir); statErr == nil {
			unlock, err := s.lockShared()
			if err != nil {
				return nil, err
			}
			loadErr := s.loadIndexLocked()
			unlock()
			if loadErr != nil {
				return nil, loadErr
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, fmt.Errorf("profiles: stat store dir: %w", statErr)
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

// Revision returns the current monotonic index revision, refreshing from disk
// for persistent stores.
func (s *Store) Revision() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.inMemoryOnly {
		if unlock, err := s.lockShared(); err == nil {
			_ = s.loadIndexLocked()
			unlock()
		}
	}
	return s.index.Revision
}

// List returns a copy of all stored profile metadata entries, refreshing from
// disk for persistent stores so changes from other Store instances are visible.
func (s *Store) List() []ProfileMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.inMemoryOnly {
		if unlock, err := s.lockShared(); err == nil {
			_ = s.loadIndexLocked()
			unlock()
		}
	}
	out := make([]ProfileMeta, len(s.index.Profiles))
	for i, p := range s.index.Profiles {
		p.ServerNames = slices.Clone(p.ServerNames)
		out[i] = p
	}
	return out
}

// GetMeta returns metadata for a single profile ID without decrypting secrets,
// refreshing from disk for persistent stores.
func (s *Store) GetMeta(id string) (ProfileMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.inMemoryOnly {
		unlock, err := s.lockShared()
		if err != nil {
			return ProfileMeta{}, err
		}
		loadErr := s.loadIndexLocked()
		unlock()
		if loadErr != nil {
			return ProfileMeta{}, loadErr
		}
	}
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
// writes the encrypted blob, and atomically updates profiles.json under the
// cross-process directory lock.
func (s *Store) ImportAndSave(raw []byte, opts ImportOptions, defaults ModeDefaults) (ProfileMeta, error) {
	imported, err := ImportRaw(raw, opts)
	if err != nil {
		return ProfileMeta{}, err
	}
	defer clear(imported.Canonical)
	defaults.AllowExternalListen = defaults.AllowExternalListen || opts.AllowExternalListen
	defaults.AllowEmptySOCKS5 = defaults.AllowEmptySOCKS5 || opts.AllowEmptySOCKS5

	id, err := newProfileID()
	if err != nil {
		return ProfileMeta{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	unlock, err := s.lockExclusive()
	if err != nil {
		return ProfileMeta{}, err
	}
	defer unlock()

	if err := s.loadIndexLocked(); err != nil {
		return ProfileMeta{}, err
	}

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
		ID:             id,
		Name:           imported.Name,
		SubscriptionID: strings.TrimSpace(opts.SubscriptionID),
		ServerCount:    len(imported.Servers),
		ServerNames:    slices.Clone(imported.ServerNames),
		ModeDefaults:   defaults,
		HasAuth:        imported.HasAuth,
		SecretRef:      secretRef,
		SecretVer:      ver,
		BlobFile:       blobFile,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	next := s.cloneIndexLocked()
	next.Revision++
	next.Profiles = append(next.Profiles, meta)
	data, err := s.commitIndexLocked(next)
	if err != nil {
		_ = s.backend.Delete(secretRef)
		s.removeBlobLocked(blobFile)
		return ProfileMeta{}, err
	}
	s.index = next
	if !s.inMemoryOnly {
		s.lastIndexRaw = data
	}
	meta.ServerNames = slices.Clone(meta.ServerNames)
	return meta, nil
}

// Update validates replacement profile data, writes a new secret version
// (ref_vN+1) and encrypted blob, atomically replaces profiles.json, and only
// then deletes the previous secret version and blob. If any step fails before
// the metadata rename commits, the previous profile remains intact and openable.
// If the target profile was modified by another Store since this Store last
// observed it, Update refreshes this Store's cache and returns ErrProfileConflict.
func (s *Store) Update(id string, raw []byte, opts ImportOptions, defaults *ModeDefaults) (ProfileMeta, error) {
	imported, err := ImportRaw(raw, opts)
	if err != nil {
		return ProfileMeta{}, err
	}
	defer clear(imported.Canonical)

	s.mu.Lock()
	defer s.mu.Unlock()

	cachedPrev, hadCached := findProfileMeta(s.index.Profiles, id)

	unlock, err := s.lockExclusive()
	if err != nil {
		return ProfileMeta{}, err
	}
	defer unlock()

	if err := s.loadIndexLocked(); err != nil {
		return ProfileMeta{}, err
	}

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
	if hadCached && prev.SecretVer != cachedPrev.SecretVer {
		return ProfileMeta{}, fmt.Errorf("%w: expected version %d, found %d", ErrProfileConflict, cachedPrev.SecretVer, prev.SecretVer)
	}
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

	subID := prev.SubscriptionID
	if trimmedSub := strings.TrimSpace(opts.SubscriptionID); trimmedSub != "" {
		subID = trimmedSub
	}

	updated := ProfileMeta{
		ID:             prev.ID,
		Name:           name,
		SubscriptionID: subID,
		ServerCount:    len(imported.Servers),
		ServerNames:    slices.Clone(imported.ServerNames),
		ModeDefaults:   md,
		HasAuth:        imported.HasAuth,
		SecretRef:      newSecretRef,
		SecretVer:      nextVer,
		BlobFile:       newBlobFile,
		CreatedAt:      prev.CreatedAt,
		UpdatedAt:      time.Now().UTC(),
	}

	next := s.cloneIndexLocked()
	next.Revision++
	next.Profiles[idx] = updated
	data, err := s.commitIndexLocked(next)
	if err != nil {
		// Roll back only the newly written version; previous secret and blob remain intact.
		_ = s.backend.Delete(newSecretRef)
		s.removeBlobLocked(newBlobFile)
		return ProfileMeta{}, err
	}
	s.index = next
	if !s.inMemoryOnly {
		s.lastIndexRaw = data
	}

	// Only after profiles.json is durably replaced, clean up the old secret & blob.
	_ = s.backend.Delete(prev.SecretRef)
	s.removeBlobLocked(prev.BlobFile)

	updated.ServerNames = slices.Clone(updated.ServerNames)
	return updated, nil
}

// Load decrypts and validates a stored profile by ID, refreshing metadata from
// disk for persistent stores.
func (s *Store) Load(id string) (*LoadedProfile, error) {
	s.mu.Lock()
	unlock, err := s.lockShared()
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	if err := s.loadIndexLocked(); err != nil {
		unlock()
		s.mu.Unlock()
		return nil, err
	}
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
		unlock()
		s.mu.Unlock()
		return nil, ErrProfileNotFound
	}
	ciphertext, err := s.readBlobLocked(meta.BlobFile)
	if err != nil {
		unlock()
		s.mu.Unlock()
		return nil, fmt.Errorf("profiles: read encrypted blob: %w", err)
	}
	key, err := s.backend.Get(meta.SecretRef)
	unlock()
	s.mu.Unlock()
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
// If the target profile was modified by another Store since this Store last
// observed it, Delete refreshes this Store's cache and returns ErrProfileConflict.
func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	cachedPrev, hadCached := findProfileMeta(s.index.Profiles, id)

	unlock, err := s.lockExclusive()
	if err != nil {
		return err
	}
	defer unlock()

	if err := s.loadIndexLocked(); err != nil {
		return err
	}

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
	if hadCached && removed.SecretVer != cachedPrev.SecretVer {
		return fmt.Errorf("%w: expected version %d, found %d", ErrProfileConflict, cachedPrev.SecretVer, removed.SecretVer)
	}
	next := s.cloneIndexLocked()
	next.Revision++
	next.Profiles = append(next.Profiles[:idx], next.Profiles[idx+1:]...)
	data, err := s.commitIndexLocked(next)
	if err != nil {
		return err
	}
	s.index = next
	if !s.inMemoryOnly {
		s.lastIndexRaw = data
	}

	errSecret := s.backend.Delete(removed.SecretRef)
	s.removeBlobLocked(removed.BlobFile)
	if errSecret != nil {
		return fmt.Errorf("profiles: delete secret: %w", errSecret)
	}
	return nil
}

type migratedItem struct {
	meta  ProfileMeta
	plain []byte
}

type secretBlobRef struct {
	secretRef string
	blobFile  string
}

func (s *Store) snapshotPlaintextProfiles() ([]migratedItem, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	unlock, err := s.lockShared()
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := s.loadIndexLocked(); err != nil {
		return nil, err
	}

	items := make([]migratedItem, 0, len(s.index.Profiles))
	clearItems := func() {
		for i := range items {
			clear(items[i].plain)
		}
	}

	for _, p := range s.index.Profiles {
		ciphertext, err := s.readBlobLocked(p.BlobFile)
		if err != nil {
			clearItems()
			return nil, fmt.Errorf("profiles: migrate read blob %s: %w", p.ID, err)
		}
		key, err := s.backend.Get(p.SecretRef)
		if err != nil {
			clearItems()
			return nil, fmt.Errorf("profiles: migrate fetch secret %s: %w", p.ID, err)
		}
		plain, err := decryptProfileBlob(SchemaVersion, p.ID, p.SecretRef, key, ciphertext)
		clear(key)
		if err != nil {
			clearItems()
			return nil, fmt.Errorf("profiles: migrate decrypt %s: %w", p.ID, err)
		}
		var cfg *config.Client
		if p.ModeDefaults.AllowEmptySOCKS5 {
			cfg, err = config.ParseClientJSONWithOptions(plain, false)
		} else {
			cfg, err = config.ParseClientJSON(plain)
		}
		if err != nil {
			clear(plain)
			clearItems()
			return nil, classifyConfigError(err, nil)
		}
		if _, err := cfg.Servers(); err != nil {
			clear(plain)
			clearItems()
			return nil, classifyConfigError(err, cfg)
		}
		metaCopy := p
		metaCopy.ServerNames = slices.Clone(p.ServerNames)
		items = append(items, migratedItem{
			meta:  metaCopy,
			plain: plain,
		})
	}
	return items, nil
}

// MigrateFrom copies all profiles from src into s under s's store lock,
// decrypting via src and re-encrypting with fresh keys in s's SecretBackend.
// Exact profile IDs, names, timestamps, server metadata, and ModeDefaults are
// preserved so active/selected profile IDs remain valid.
//
// Existing profiles already present in s are preserved; if an ID already exists
// in s it is atomically updated to a new secret version. If any profile fails to
// read, decrypt, validate, encrypt, store its secret, or commit profiles.json,
// all newly written blobs and secrets in s are rolled back and src is never
// mutated.
func (s *Store) MigrateFrom(src *Store) error {
	if s == nil {
		return errors.New("profiles: nil destination store")
	}
	if src == nil || src == s {
		return nil
	}

	items, err := src.snapshotPlaintextProfiles()
	if err != nil {
		return err
	}
	defer func() {
		for i := range items {
			clear(items[i].plain)
		}
	}()
	if len(items) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	unlock, err := s.lockExclusive()
	if err != nil {
		return err
	}
	defer unlock()

	if err := s.loadIndexLocked(); err != nil {
		return err
	}

	next := s.cloneIndexLocked()
	var written []secretBlobRef
	var replaced []secretBlobRef
	rollback := func() {
		for _, w := range written {
			_ = s.backend.Delete(w.secretRef)
			s.removeBlobLocked(w.blobFile)
		}
	}

	for _, item := range items {
		existingIdx := -1
		for i, p := range next.Profiles {
			if p.ID == item.meta.ID {
				existingIdx = i
				break
			}
		}

		ver := uint64(1)
		if existingIdx >= 0 {
			ver = next.Profiles[existingIdx].SecretVer + 1
			if ver == 0 {
				ver = 1
			}
		}
		secretRef := formatSecretRef(item.meta.ID, ver)
		blobFile := formatBlobFile(item.meta.ID, ver)

		ciphertext, key, err := encryptProfileBlob(SchemaVersion, item.meta.ID, secretRef, item.plain)
		if err != nil {
			rollback()
			return err
		}
		if err := s.writeBlobLocked(blobFile, ciphertext); err != nil {
			clear(key)
			rollback()
			return err
		}
		err = s.backend.Set(secretRef, key)
		clear(key)
		if err != nil {
			s.removeBlobLocked(blobFile)
			rollback()
			return fmt.Errorf("profiles: store secret: %w", err)
		}
		written = append(written, secretBlobRef{secretRef: secretRef, blobFile: blobFile})

		migratedMeta := item.meta
		migratedMeta.ServerNames = slices.Clone(item.meta.ServerNames)
		migratedMeta.SecretRef = secretRef
		migratedMeta.SecretVer = ver
		migratedMeta.BlobFile = blobFile

		if existingIdx >= 0 {
			replaced = append(replaced, secretBlobRef{
				secretRef: next.Profiles[existingIdx].SecretRef,
				blobFile:  next.Profiles[existingIdx].BlobFile,
			})
			next.Profiles[existingIdx] = migratedMeta
		} else {
			next.Profiles = append(next.Profiles, migratedMeta)
		}
	}

	next.Revision++
	data, err := s.commitIndexLocked(next)
	if err != nil {
		rollback()
		return err
	}
	s.index = next
	if !s.inMemoryOnly {
		s.lastIndexRaw = data
	}

	for _, old := range replaced {
		_ = s.backend.Delete(old.secretRef)
		s.removeBlobLocked(old.blobFile)
	}
	return nil
}

func findProfileMeta(profiles []ProfileMeta, id string) (ProfileMeta, bool) {
	for _, p := range profiles {
		if p.ID == id {
			return p, true
		}
	}
	return ProfileMeta{}, false
}

func (s *Store) loadIndexLocked() error {
	if s.inMemoryOnly {
		return nil
	}
	raw, err := os.ReadFile(s.IndexPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.index = indexFile{SchemaVersion: SchemaVersion}
			s.lastIndexRaw = nil
			return nil
		}
		return fmt.Errorf("profiles: read index: %w", err)
	}
	if s.lastIndexRaw != nil && bytes.Equal(raw, s.lastIndexRaw) {
		return nil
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
	for _, p := range idx.Profiles {
		if err := validateBlobFile(p.BlobFile); err != nil {
			return fmt.Errorf("profiles: invalid index entry %q: %w", p.ID, err)
		}
	}
	s.index = idx
	s.lastIndexRaw = raw
	return nil
}

func validateBlobFile(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || filepath.Base(name) != name {
		return errors.New("invalid blob filename")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return errors.New("invalid blob filename")
		}
	}
	return nil
}

func (s *Store) cloneIndexLocked() indexFile {
	cp := indexFile{
		SchemaVersion: SchemaVersion,
		Revision:      s.index.Revision,
		Profiles:      make([]ProfileMeta, len(s.index.Profiles)),
	}
	for i, p := range s.index.Profiles {
		p.ServerNames = slices.Clone(p.ServerNames)
		cp.Profiles[i] = p
	}
	return cp
}

func (s *Store) commitIndexLocked(next indexFile) ([]byte, error) {
	data, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("profiles: encode index: %w", err)
	}
	data = append(data, '\n')
	if s.beforeIndexWrite != nil {
		if err := s.beforeIndexWrite(s.IndexPath(), data); err != nil {
			return nil, err
		}
	}
	if s.inMemoryOnly {
		return data, nil
	}
	if err := writeFileAtomic(s.IndexPath(), data, 0o600); err != nil {
		return nil, err
	}
	return data, nil
}

func (s *Store) writeBlobLocked(blobFile string, data []byte) error {
	if err := validateBlobFile(blobFile); err != nil {
		return err
	}
	if s.inMemoryOnly {
		cp := make([]byte, len(data))
		copy(cp, data)
		s.memBlobs[blobFile] = cp
		return nil
	}
	blobsDir := filepath.Join(s.dir, "blobs")
	if err := os.MkdirAll(blobsDir, 0o700); err != nil {
		return fmt.Errorf("profiles: create blobs dir: %w", err)
	}
	path := filepath.Join(blobsDir, blobFile)
	return writeFileAtomic(path, data, 0o600)
}

func (s *Store) readBlobLocked(blobFile string) ([]byte, error) {
	if err := validateBlobFile(blobFile); err != nil {
		return nil, err
	}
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
	if blobFile == "" || validateBlobFile(blobFile) != nil {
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
