package config

import (
	"errors"
	"strings"
)

// ServerNameIndex resolves display names used by routing rules. A link may
// legitimately be called "NL" alongside "nl". Older rules with different
// casing are accepted only when they identify a single server.
type ServerNameIndex struct {
	exact, folded map[string]int
}

var (
	ErrUnknownServerName   = errors.New("unknown server")
	ErrAmbiguousServerName = errors.New("ambiguous server name")
)

func NewServerNameIndex(names []string) ServerNameIndex {
	idx := ServerNameIndex{make(map[string]int, len(names)), make(map[string]int, len(names))}
	add := func(m map[string]int, key string, i int) {
		if _, exists := m[key]; exists {
			m[key] = -1
		} else {
			m[key] = i
		}
	}
	for i, name := range names {
		name = strings.TrimSpace(name)
		if name != "" {
			add(idx.exact, name, i)
			add(idx.folded, strings.ToLower(name), i)
		}
	}
	return idx
}

func (idx ServerNameIndex) Lookup(name string) (int, error) {
	name = strings.TrimSpace(name)
	i, ok := idx.exact[name]
	if !ok {
		i, ok = idx.folded[strings.ToLower(name)]
	}
	if !ok {
		return -1, ErrUnknownServerName
	}
	if i < 0 {
		return -1, ErrAmbiguousServerName
	}
	return i, nil
}
