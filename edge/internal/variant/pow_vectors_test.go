package variant

import (
	"encoding/hex"
	"testing"

	"antibot/internal/contract"
)

// TestArgonVectorForJS prints the reference tag prefix the JS/WASM kernels are compared with (seed i*17+3, nonce 7).
func TestArgonVectorForJS(t *testing.T) {
	seed := make([]byte, 16)
	for i := range seed {
		seed[i] = byte(i*17 + 3)
	}
	t.Logf("argon2id nonce 7: %s", hex.EncodeToString(contract.PowArgon2Digest(seed, 7)[:8]))
}
