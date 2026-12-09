package config

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// ACMEConfig is the on-demand TLS configuration (architecture 17.2).
type ACMEConfig struct {
	Enabled bool   // AB_ACME_ENABLED (default 0)
	CA      string // AB_ACME_CA: directory URL ("" = Let's Encrypt production)
	CARoot  string // AB_ACME_CA_ROOT: PEM file trusted for the CA's directory/API (Pebble)
	Email   string // AB_ACME_EMAIL
	Agree   bool   // AB_ACME_AGREE: the CA's terms of service are accepted
	// RatePerMin caps new issuances per minute per edge process (AB_ACME_RATE_PER_MIN, default 10).
	RatePerMin int
	// StorageKeys are the AES-256 keys of AB_ACME_STORAGE_KEY (comma separated, first = current, others decrypt only).
	StorageKeys [][]byte
	// HTTPSPort is the public HTTPS port used in HTTP->HTTPS redirects (AB_ACME_HTTPS_PORT, "" = 443).
	HTTPSPort string
}

// ParseStorageKeys parses a comma separated list of AES-256 keys, each 64 hex characters or the base64 of 32 bytes.
func ParseStorageKeys(v string) ([][]byte, error) {
	var out [][]byte
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		var k []byte
		if b, err := hex.DecodeString(p); err == nil && len(b) == 32 {
			k = b
		} else if b, err := base64.StdEncoding.DecodeString(p); err == nil && len(b) == 32 {
			k = b
		} else if b, err := base64.RawStdEncoding.DecodeString(p); err == nil && len(b) == 32 {
			k = b
		} else {
			return nil, errors.New("AB_ACME_STORAGE_KEY must be 32 bytes as 64 hex characters or base64 (comma separated for rotation)")
		}
		out = append(out, k)
	}
	return out, nil
}

// loadACME reads the AB_ACME_* variables; problems are appended to errs.
func loadACME(get func(k, def string) string, errs *[]error) ACMEConfig {
	a := ACMEConfig{
		Enabled: truthy(get("AB_ACME_ENABLED", "0")),
		CA:      get("AB_ACME_CA", ""),
		CARoot:  get("AB_ACME_CA_ROOT", ""),
		Email:   get("AB_ACME_EMAIL", ""),
		Agree:   truthy(get("AB_ACME_AGREE", "0")),
	}
	n, err := strconv.Atoi(get("AB_ACME_RATE_PER_MIN", "10"))
	if err != nil || n < 1 || n > 10000 {
		*errs = append(*errs, errors.New("AB_ACME_RATE_PER_MIN must be an integer in 1..10000"))
	}
	a.RatePerMin = n
	a.HTTPSPort = get("AB_ACME_HTTPS_PORT", "")
	if v := get("AB_ACME_STORAGE_KEY", ""); v != "" {
		keys, kerr := ParseStorageKeys(v)
		if kerr != nil {
			*errs = append(*errs, kerr)
		}
		a.StorageKeys = keys
	}
	if a.Enabled {
		if !a.Agree {
			*errs = append(*errs, errors.New("AB_ACME_AGREE=1 is required when AB_ACME_ENABLED=1"))
		}
		if len(a.StorageKeys) == 0 {
			*errs = append(*errs, errors.New("AB_ACME_STORAGE_KEY is required when AB_ACME_ENABLED=1"))
		}
	}
	return a
}

// StorageKeyFingerprint is a short non-reversible identifier of a storage key (used to select the key on decrypt).
func StorageKeyFingerprint(k []byte) [4]byte {
	h := sha256.Sum256(append([]byte("ab-acme-key-id|"), k...))
	var f [4]byte
	copy(f[:], h[:4])
	return f
}
