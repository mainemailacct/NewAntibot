package acme

import (
	"context"
	"encoding/json"
	"time"
)

// Certificate states stored in ab:acme:status:{host}.
const (
	StatePending = "pending"
	StateValid   = "valid"
	StateFailed  = "failed"
)

// StatusKey returns the Redis key of a host's TLS status record.
func StatusKey(host string) string { return "ab:acme:status:" + host }

// Status is the JSON stored at ab:acme:status:{host} and exposed by the API as the domain's "tls" field.
type Status struct {
	State     string     `json:"state"`
	NotAfter  *time.Time `json:"notAfter"`
	LastError *string    `json:"lastError"`
	UpdatedAt time.Time  `json:"updatedAt"`
}

// setStatus writes the status record on a state change. keepNotAfter retains the previous notAfter (a failed
// renewal does not make the still-installed certificate invalid); lastErr "" clears the error.
func (m *Manager) setStatus(host, state string, notAfter *time.Time, lastErr string, keepNotAfter bool) {
	if host == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	st := Status{State: state, NotAfter: notAfter, UpdatedAt: m.opt.Now().UTC()}
	if lastErr != "" {
		e := truncate(lastErr, 500)
		st.LastError = &e
	}
	if keepNotAfter && st.NotAfter == nil {
		if raw, err := m.rdb.Get(ctx, StatusKey(host)).Bytes(); err == nil {
			var prev Status
			if json.Unmarshal(raw, &prev) == nil {
				st.NotAfter = prev.NotAfter
			}
		}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	if err := m.rdb.Set(ctx, StatusKey(host), b, 0).Err(); err != nil {
		m.log.Warn("acme status write failed", "host", host, "err", err.Error())
	}
}
