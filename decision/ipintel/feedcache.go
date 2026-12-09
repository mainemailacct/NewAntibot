package ipintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// feedMeta is stored next to each cached feed as <name>.meta.json.
type feedMeta struct {
	FetchedAt time.Time `json:"fetchedAt"`
	ETag      string    `json:"etag,omitempty"`
	URL       string    `json:"url,omitempty"`
	Bytes     int       `json:"bytes"`
}

func (in *Intel) feedDir() string { return filepath.Join(in.opts.DataDir, "feeds") }

func (in *Intel) feedPath(f Feed) string { return filepath.Join(in.feedDir(), f.Name+f.Ext()) }

func (in *Intel) feedURL(f Feed) string { return f.URL }

func readMeta(path string) (feedMeta, bool) {
	var m feedMeta
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &m) != nil {
		return m, false
	}
	return m, true
}

// loadFeed returns the parsed prefixes of f from the on-disk cache, reusing
// the previous parse when the file is unchanged and keeping the last good
// parse when the new file is unreadable/invalid.
func (in *Intel) loadFeed(f Feed) []netip.Prefix {
	if in.opts.DataDir == "" {
		return nil
	}
	path := in.feedPath(f)
	sig, ok := statSig(path)
	prev := in.loaded[f.Name]
	if !ok {
		return prev.prefixes
	}
	if prev.sig == sig {
		return prev.prefixes
	}
	body, err := os.ReadFile(path)
	if err == nil {
		var ps []netip.Prefix
		if ps, err = ParseFeed(f.Format, body); err == nil && (len(ps) > 0 || len(body) == 0) {
			in.loaded[f.Name] = feedState{sig: sig, prefixes: ps}
			in.log.Info("ipintel: loaded feed", "feed", f.Name, "prefixes", len(ps))
			return ps
		} else if err == nil {
			err = fmt.Errorf("no prefixes parsed from %d bytes", len(body))
		}
	}
	in.log.Warn("ipintel: bad feed file; keeping previous data", "feed", f.Name, "err", err)
	return prev.prefixes
}

// downloadFeeds fetches every feed whose cache is older than the refresh
// interval (or all when force). Failures are logged and leave the cache as is.
func (in *Intel) downloadFeeds(ctx context.Context, force bool) {
	maxAge := in.opts.RefreshInterval
	if maxAge <= 0 {
		maxAge = 6 * time.Hour
	}
	if err := os.MkdirAll(in.feedDir(), 0o755); err != nil {
		in.log.Warn("ipintel: cannot create feed dir", "err", err)
		return
	}
	for _, f := range in.feeds {
		if ctx.Err() != nil {
			return
		}
		metaPath := in.feedPath(f)[:len(in.feedPath(f))-len(f.Ext())] + ".meta.json"
		meta, hasMeta := readMeta(metaPath)
		if _, err := os.Stat(in.feedPath(f)); err != nil {
			hasMeta = false
		}
		if !force && hasMeta && time.Since(meta.FetchedAt) < maxAge {
			continue
		}
		if err := in.fetchFeed(ctx, f, meta, hasMeta, metaPath); err != nil {
			in.log.Warn("ipintel: feed download failed; keeping cached copy", "feed", f.Name, "err", err)
		}
	}
}

func (in *Intel) fetchFeed(ctx context.Context, f Feed, meta feedMeta, hasMeta bool, metaPath string) error {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, in.feedURL(f), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "antibot-ipintel/1")
	if hasMeta && meta.ETag != "" {
		req.Header.Set("If-None-Match", meta.ETag)
	}
	resp, err := in.opts.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && hasMeta:
		meta.FetchedAt = time.Now().UTC()
		return writeJSONAtomic(metaPath, meta)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("http status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxFeedBytes {
		return fmt.Errorf("feed larger than %d bytes", maxFeedBytes)
	}
	// Validate before replacing the cache: never overwrite good data with junk.
	ps, err := ParseFeed(f.Format, body)
	if err != nil {
		return fmt.Errorf("invalid body: %w", err)
	}
	if len(ps) == 0 {
		return fmt.Errorf("body contains no prefixes")
	}
	if err := writeFileAtomic(in.feedPath(f), body); err != nil {
		return err
	}
	return writeJSONAtomic(metaPath, feedMeta{
		FetchedAt: time.Now().UTC(), ETag: resp.Header.Get("ETag"), URL: f.URL, Bytes: len(body),
	})
}

func writeJSONAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, b)
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
