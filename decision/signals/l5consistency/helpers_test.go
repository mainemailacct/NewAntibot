package l5consistency

import (
	"os"
	"path/filepath"
	"testing"
)

// devtestClientHello returns a real Playwright Chromium ClientHello captured by the tlsfp tests.
func devtestClientHello(t *testing.T) []byte {
	t.Helper()
	dir := filepath.Join("..", "..", "fingerprint", "tlsfp", "testdata", "captures")
	b, err := os.ReadFile(filepath.Join(dir, "chromium-playwright-headed.bin"))
	if err != nil {
		matches, _ := filepath.Glob(filepath.Join(dir, "*.bin"))
		t.Skipf("go capture missing (%v), have %v", err, matches)
	}
	return b
}
