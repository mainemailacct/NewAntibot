package server

import "testing"

func TestServerLimits(t *testing.T) {
	if readTimeout <= readHeaderTimeout || idleTimeout < readTimeout || maxHeaderBytes != 32<<10 {
		t.Fatalf("unexpected limits: %v %v %v %d", readHeaderTimeout, readTimeout, idleTimeout, maxHeaderBytes)
	}
}
