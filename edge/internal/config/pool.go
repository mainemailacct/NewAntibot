package config

import (
	"errors"
	"strconv"
	"strings"
)

// PoolConfig is the cross-site telemetry pool configuration (architecture 17.3).
type PoolConfig struct {
	// Key is AB_POOL_KEY, the HMAC key of pool ids and org tags. Empty disables pooling entirely
	// (nothing is published, consumed or read).
	Key []byte
	// MinOrgs is AB_POOL_MIN_ORGS (default 3): other orgs needed before l8.pool.flagged fires.
	MinOrgs int
	// MaxPerOrgMin is AB_POOL_MAX_PER_ORG_MIN (default 600): reports accepted per org per minute.
	MaxPerOrgMin int
}

// loadPool reads the AB_POOL_* variables; problems are appended to errs.
func loadPool(get func(k, def string) string, env string, errs *[]error) PoolConfig {
	p := PoolConfig{Key: []byte(get("AB_POOL_KEY", ""))}
	if len(p.Key) > 0 && len(p.Key) < 16 {
		*errs = append(*errs, errors.New("AB_POOL_KEY must be at least 16 characters"))
	}
	if lk := strings.ToLower(string(p.Key)); env == "prod" && (strings.Contains(lk, "dev-only") || strings.Contains(lk, "change-me")) {
		*errs = append(*errs, errors.New("AB_POOL_KEY is a placeholder (contains dev-only or change-me); set a random key (openssl rand -hex 24) when AB_ENV=prod"))
	}
	var err error
	if p.MinOrgs, err = strconv.Atoi(get("AB_POOL_MIN_ORGS", "3")); err != nil || p.MinOrgs < 2 || p.MinOrgs > 100 {
		*errs = append(*errs, errors.New("AB_POOL_MIN_ORGS must be an integer in 2..100"))
	}
	if p.MaxPerOrgMin, err = strconv.Atoi(get("AB_POOL_MAX_PER_ORG_MIN", "600")); err != nil || p.MaxPerOrgMin < 1 || p.MaxPerOrgMin > 1000000 {
		*errs = append(*errs, errors.New("AB_POOL_MAX_PER_ORG_MIN must be an integer in 1..1000000"))
	}
	return p
}
