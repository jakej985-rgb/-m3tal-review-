package analyzers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"

	"github.com/jakej985-rgb/m3tal-review/internal/review"
)

const maxCacheEntries = 512

// ResultCache memoizes analyzer results keyed on analyzer ID, version, config,
// file classifications, and file contents.
type ResultCache struct {
	mu      sync.RWMutex
	version string
	entries map[string][]review.Finding
}

type persistedCache struct {
	Version string                      `json:"version"`
	Entries map[string][]review.Finding `json:"entries"`
}

// NewResultCache creates an in-memory incremental analyzer cache keyed by tool version.
func NewResultCache(version string) *ResultCache {
	return &ResultCache{
		version: version,
		entries: make(map[string][]review.Finding),
	}
}

// LoadResultCache loads a persisted analyzer cache from path if its version matches.
// Missing, unreadable, or mismatched caches degrade cleanly to a fresh cache.
func LoadResultCache(version, path string) *ResultCache {
	c := NewResultCache(version)
	if path == "" {
		return c
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return c
	}
	var pc persistedCache
	if err := json.Unmarshal(raw, &pc); err != nil || pc.Version != version || len(pc.Entries) == 0 {
		return c
	}
	for k, v := range pc.Entries {
		if len(c.entries) >= maxCacheEntries {
			break
		}
		cp := make([]review.Finding, len(v))
		copy(cp, v)
		c.entries[k] = cp
	}
	return c
}

// Save atomically persists the cache to path.
func (c *ResultCache) Save(path string) error {
	if c == nil || path == "" {
		return nil
	}
	c.mu.RLock()
	pc := persistedCache{
		Version: c.version,
		Entries: make(map[string][]review.Finding, len(c.entries)),
	}
	for k, v := range c.entries {
		if len(pc.Entries) >= maxCacheEntries {
			break
		}
		cp := make([]review.Finding, len(v))
		copy(cp, v)
		pc.Entries[k] = cp
	}
	c.mu.RUnlock()

	data, err := json.Marshal(pc)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".analyzers-cache-*")
	if err != nil {
		return err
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
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (c *ResultCache) key(analyzerID, configKey string, files []TargetFile) string {
	h := sha256.New()
	h.Write([]byte(c.version))
	h.Write([]byte{0})
	h.Write([]byte(analyzerID))
	h.Write([]byte{0})
	h.Write([]byte(configKey))
	h.Write([]byte{0})
	sorted := make([]TargetFile, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Path != sorted[j].Path {
			return sorted[i].Path < sorted[j].Path
		}
		if targetRegionStart(sorted[i]) != targetRegionStart(sorted[j]) {
			return targetRegionStart(sorted[i]) < targetRegionStart(sorted[j])
		}
		return targetRegionEnd(sorted[i]) < targetRegionEnd(sorted[j])
	})
	for _, f := range sorted {
		h.Write([]byte(f.Path))
		h.Write([]byte{0})
		h.Write([]byte(f.Language))
		h.Write([]byte{0})
		h.Write([]byte(f.LanguageID))
		h.Write([]byte{0})
		h.Write([]byte(f.Status))
		h.Write([]byte{0})
		h.Write([]byte(f.AmbiguousFamily))
		h.Write([]byte{0})
		h.Write([]byte(strconv.FormatFloat(f.Confidence, 'g', -1, 64)))
		h.Write([]byte{0})
		for _, evidence := range f.Evidence {
			h.Write([]byte(evidence))
			h.Write([]byte{0})
		}
		if f.Region != nil {
			h.Write([]byte(strconv.Itoa(f.Region.StartByte)))
			h.Write([]byte{':'})
			h.Write([]byte(strconv.Itoa(f.Region.EndByte)))
		}
		h.Write([]byte{0})
		h.Write([]byte(f.Content))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func targetRegionStart(f TargetFile) int {
	if f.Region == nil {
		return -1
	}
	return f.Region.StartByte
}

func targetRegionEnd(f TargetFile) int {
	if f.Region == nil {
		return -1
	}
	return f.Region.EndByte
}

// Get returns cached findings for the analyzer + config + file set if present.
func (c *ResultCache) Get(analyzerID, configKey string, files []TargetFile) ([]review.Finding, bool) {
	if c == nil {
		return nil, false
	}
	k := c.key(analyzerID, configKey, files)
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.entries[k]
	if !ok {
		return nil, false
	}
	out := make([]review.Finding, len(v))
	copy(out, v)
	return out, true
}

// Put stores findings for the analyzer + config + file set.
func (c *ResultCache) Put(analyzerID, configKey string, files []TargetFile, findings []review.Finding) {
	if c == nil {
		return
	}
	k := c.key(analyzerID, configKey, files)
	cp := make([]review.Finding, len(findings))
	copy(cp, findings)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxCacheEntries {
		if _, exists := c.entries[k]; !exists {
			return
		}
	}
	c.entries[k] = cp
}
