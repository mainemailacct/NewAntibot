package acme

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"antibot/edge/internal/config"
)

// Sealed value layout: version(1) | key fingerprint(4) | nonce(12) | AES-256-GCM ciphertext+tag.
// The storage key name is bound as additional data so a value cannot be moved to another key.
const sealVersion = 1

// sealer encrypts storage values. keys[0] encrypts; every key decrypts. Rotation: prepend the new key to
// AB_ACME_STORAGE_KEY (comma separated) and keep the old one until renewals have rewritten every value
// (or until the values were re-stored), then drop it.
type sealer struct {
	keys []sealKey
}

type sealKey struct {
	id  [4]byte
	gcm cipher.AEAD
}

func newSealer(keys [][]byte) (*sealer, error) {
	if len(keys) == 0 {
		return nil, errors.New("acme: at least one storage key is required")
	}
	s := &sealer{}
	for _, k := range keys {
		if len(k) != 32 {
			return nil, errors.New("acme: storage key must be 32 bytes")
		}
		blk, err := aes.NewCipher(k)
		if err != nil {
			return nil, err
		}
		g, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		s.keys = append(s.keys, sealKey{id: config.StorageKeyFingerprint(k), gcm: g})
	}
	return s, nil
}

func (s *sealer) seal(name string, plain []byte) ([]byte, error) {
	k := s.keys[0]
	out := make([]byte, 0, 1+4+k.gcm.NonceSize()+len(plain)+k.gcm.Overhead())
	out = append(out, sealVersion)
	out = append(out, k.id[:]...)
	nonce := make([]byte, k.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out = append(out, nonce...)
	return k.gcm.Seal(out, nonce, plain, []byte(name)), nil
}

func (s *sealer) open(name string, blob []byte) ([]byte, error) {
	if len(blob) < 1+4+12+16 || blob[0] != sealVersion {
		return nil, errors.New("acme: malformed stored value")
	}
	for _, k := range s.keys {
		if string(blob[1:5]) != string(k.id[:]) {
			continue
		}
		n := k.gcm.NonceSize()
		plain, err := k.gcm.Open(nil, blob[5:5+n], blob[5+n:], []byte(name))
		if err != nil {
			return nil, fmt.Errorf("acme: decrypt %q: %w", name, err)
		}
		return plain, nil
	}
	return nil, errors.New("acme: stored value was encrypted with an unknown storage key")
}
