package vestigium

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// PersistedGraph is the versioned on-disk JSON representation of a Graph.
type PersistedGraph struct {
	Schema string  `json:"schema"`
	Claims []Claim `json:"claims"`
}

// MarshalJSONGraph validates and serializes g into deterministic, indented
// versioned JSON.
func MarshalJSONGraph(g *Graph) ([]byte, error) {
	if g == nil {
		return nil, fmt.Errorf("%w: graph is nil", ErrInvalidInput)
	}
	if err := g.Validate(); err != nil {
		return nil, err
	}
	payload := PersistedGraph{
		Schema: SchemaVersion,
		Claims: g.List(),
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	return data, nil
}

// UnmarshalJSONGraph strictly decodes and validates a versioned JSON graph.
func UnmarshalJSONGraph(data []byte) (*Graph, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%w: empty graph payload", ErrCorruptGraph)
	}
	if err := validateStrictJSON(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var payload PersistedGraph
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCorruptGraph, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: unexpected trailing data after JSON graph", ErrCorruptGraph)
	}
	if payload.Schema != SchemaVersion {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrUnsupportedSchema, payload.Schema, SchemaVersion)
	}

	g := New()
	for _, raw := range payload.Claims {
		if _, exists := g.claims[raw.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate claim id %q in persisted graph", ErrCorruptGraph, raw.ID)
		}
		c := cloneClaim(raw)
		if shaHex, err := NormalizeSHA256(c.EvidenceSHA256); err == nil {
			c.EvidenceSHA256 = shaHex
		}
		if !c.Expiry.IsZero() {
			c.Expiry = c.Expiry.UTC()
		}
		if !c.CreatedAt.IsZero() {
			c.CreatedAt = c.CreatedAt.UTC()
		}
		if !c.UpdatedAt.IsZero() {
			c.UpdatedAt = c.UpdatedAt.UTC()
		}
		if c.DependencySnapshots != nil {
			for k, snap := range c.DependencySnapshots {
				if shaHex, err := NormalizeSHA256(snap.EvidenceSHA256); err == nil {
					snap.EvidenceSHA256 = shaHex
					c.DependencySnapshots[k] = snap
				}
			}
		}
		g.claims[c.ID] = c
	}

	if err := g.Validate(); err != nil {
		return nil, err
	}

	// Normalize dependency slice order and reason order after validation.
	for id, c := range g.claims {
		slices.Sort(c.Dependencies)
		c.StaleReasons = dedupeAndSortReasons(c.StaleReasons)
		g.claims[id] = c
	}

	return g, nil
}

var (
	pathLocksMu sync.Mutex
	pathLocks   = make(map[string]*pathLockEntry)
)

type pathLockEntry struct {
	mu   sync.Mutex
	refs int
}

func lockInProcess(key string) func() {
	pathLocksMu.Lock()
	entry := pathLocks[key]
	if entry == nil {
		entry = &pathLockEntry{}
		pathLocks[key] = entry
	}
	entry.refs++
	pathLocksMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		pathLocksMu.Lock()
		entry.refs--
		if entry.refs == 0 {
			delete(pathLocks, key)
		}
		pathLocksMu.Unlock()
	}
}

func graphLockPaths(path string) (lockPath, inProcessKey string, err error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", "", fmt.Errorf("vestigium: resolve graph path: %w", err)
	}
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", fmt.Errorf("vestigium: create parent directory: %w", err)
	}
	canonicalDir := dir
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		canonicalDir = resolved
	}
	lockPath = filepath.Join(canonicalDir, "."+base+".lock")
	inProcessKey = filepath.Join(canonicalDir, base)
	return lockPath, inProcessKey, nil
}

func checkDestinationPath(path string) (os.FileMode, error) {
	mode := os.FileMode(0o600)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("%w: refusing to overwrite symlink %q", ErrInvalidInput, path)
		}
		if !info.Mode().IsRegular() {
			return 0, fmt.Errorf("%w: destination %q is not a regular file", ErrInvalidInput, path)
		}
		mode = info.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, fmt.Errorf("vestigium: stat destination: %w", err)
	}
	return mode, nil
}

// Save atomically persists g as a versioned JSON file at path while holding
// the cross-process writer lock for path. It writes to a temporary file in the
// destination directory, fsyncs, closes, and atomically renames over path so
// readers never observe partial writes.
func Save(path string, g *Graph) error {
	if path == "" {
		return fmt.Errorf("%w: path must not be empty", ErrInvalidInput)
	}
	data, err := MarshalJSONGraph(g)
	if err != nil {
		return err
	}
	if _, err := checkDestinationPath(path); err != nil {
		return err
	}

	unlock, err := lockGraphPath(path)
	if err != nil {
		return err
	}
	defer unlock()

	return saveDataUnlocked(path, data)
}

// Update executes fn against the graph persisted at path while holding a short
// cross-process writer lock. It loads an existing graph or starts with an empty
// graph when path does not yet exist, invokes fn, and validates and atomically
// saves the graph if and only if fn returns nil.
func Update(path string, fn func(*Graph) error) error {
	if path == "" {
		return fmt.Errorf("%w: path must not be empty", ErrInvalidInput)
	}
	if fn == nil {
		return fmt.Errorf("%w: update callback must not be nil", ErrInvalidInput)
	}
	if _, err := checkDestinationPath(path); err != nil {
		return err
	}

	unlock, err := lockGraphPath(path)
	if err != nil {
		return err
	}
	defer unlock()

	if _, err := checkDestinationPath(path); err != nil {
		return err
	}

	g, err := OpenOrCreate(path)
	if err != nil {
		return err
	}
	if err := fn(g); err != nil {
		return err
	}
	return saveUnlocked(path, g)
}

func saveUnlocked(path string, g *Graph) error {
	if path == "" {
		return fmt.Errorf("%w: path must not be empty", ErrInvalidInput)
	}
	data, err := MarshalJSONGraph(g)
	if err != nil {
		return err
	}
	return saveDataUnlocked(path, data)
}

func saveDataUnlocked(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("vestigium: create parent directory: %w", err)
	}

	mode, err := checkDestinationPath(path)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".vestigium-*.tmp")
	if err != nil {
		return fmt.Errorf("vestigium: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("vestigium: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("vestigium: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("vestigium: close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("vestigium: chmod temp file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("vestigium: atomic rename: %w", err)
	}
	cleanup = false

	syncDir(dir)
	return nil
}

// Load reads and strictly validates a persisted JSON graph from path using
// DefaultMaxGraphBytes. Symlinks, non-regular files, TOCTOU swaps, and
// oversized files fail closed.
func Load(path string) (*Graph, error) {
	return LoadWithLimit(path, DefaultMaxGraphBytes)
}

// LoadWithLimit reads and strictly validates a persisted JSON graph from path
// capped at maxBytes. Symlinks, non-regular files, TOCTOU swaps, and files
// exceeding maxBytes fail closed.
func LoadWithLimit(path string, maxBytes int64) (*Graph, error) {
	data, err := readRegularFileLimited(path, maxBytes)
	if err != nil {
		return nil, err
	}
	return UnmarshalJSONGraph(data)
}

// OpenOrCreate loads an existing graph from path, or returns a new empty Graph
// when path does not yet exist. Symlinks, non-regular files, oversized files,
// and corrupt graphs still fail closed.
func OpenOrCreate(path string) (*Graph, error) {
	g, err := Load(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return New(), nil
		}
		return nil, err
	}
	return g, nil
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	defer d.Close()
	_ = d.Sync()
}

func validateStrictJSON(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: invalid UTF-8 in JSON payload", ErrCorruptGraph)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptGraph, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return fmt.Errorf("%w: expected top-level JSON object", ErrCorruptGraph)
	}
	if err := validateJSONObject(dec, false); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: unexpected trailing data after JSON graph", ErrCorruptGraph)
	}
	return nil
}

func validateJSONObject(dec *json.Decoder, isSnapshotMap bool) error {
	seen := make(map[string]struct{})
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrCorruptGraph, err)
		}
		key, ok := tok.(string)
		if !ok {
			return fmt.Errorf("%w: expected string object key", ErrCorruptGraph)
		}
		if isSnapshotMap {
			if _, dup := seen[key]; dup {
				return fmt.Errorf("%w: duplicate dependency_snapshots key %q", ErrCorruptGraph, key)
			}
			seen[key] = struct{}{}
		} else {
			lower := strings.ToLower(key)
			if key != lower {
				return fmt.Errorf("%w: non-canonical JSON key %q", ErrCorruptGraph, key)
			}
			if _, dup := seen[lower]; dup {
				return fmt.Errorf("%w: duplicate JSON key %q", ErrCorruptGraph, key)
			}
			seen[lower] = struct{}{}
		}
		childIsSnapshotMap := !isSnapshotMap && key == "dependency_snapshots"
		if err := validateJSONValue(dec, childIsSnapshotMap); err != nil {
			return err
		}
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptGraph, err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return fmt.Errorf("%w: expected closing '}'", ErrCorruptGraph)
	}
	return nil
}

func validateJSONValue(dec *json.Decoder, isSnapshotMap bool) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCorruptGraph, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return validateJSONObject(dec, isSnapshotMap)
	case '[':
		for dec.More() {
			if err := validateJSONValue(dec, false); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrCorruptGraph, err)
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return fmt.Errorf("%w: expected closing ']'", ErrCorruptGraph)
		}
		return nil
	default:
		return fmt.Errorf("%w: unexpected JSON delimiter %q", ErrCorruptGraph, delim)
	}
}
