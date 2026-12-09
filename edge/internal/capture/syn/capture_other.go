//go:build !linux

package syn

import "sync"

type platform struct{}

var warnOnce sync.Once

// New returns an inert Capture: TCP SYN capture needs Linux AF_PACKET. When
// cfg.Enabled is set it logs once that fingerprinting is unavailable. It
// never returns an error on this platform.
func New(cfg Config) (*Capture, error) {
	c := newCapture(cfg)
	if cfg.Enabled {
		warnOnce.Do(func() {
			c.cfg.Logger.Warn("TCP SYN fingerprinting unavailable on this OS; Lookup will always miss")
		})
	}
	return c, nil
}

// Close is a no-op.
func (c *Capture) Close() error { return nil }
