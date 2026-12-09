package server

import "time"

// HTTP server limits shared by the plain, TLS (TCP) and HTTP/3 listeners (T-055 F-5): a slow client cannot hold a
// connection or goroutine beyond these bounds.
const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second // whole request including body
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 32 << 10
)
