// Command edge is the ANTIBOT redirect edge service.
//
// "edge -healthcheck" probes /healthz on AB_EDGE_HTTP_ADDR and exits 0/1; it is
// used as the container HEALTHCHECK (distroless images have no curl).
package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"antibot/edge/internal/config"
	"antibot/edge/internal/server"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(healthcheck())
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil)).With("svc", "edge")
	cfg, err := config.Load()
	if err != nil {
		log.Error("config", "err", err.Error())
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := server.Run(ctx, cfg, log); err != nil {
		log.Error("edge exited", "err", err.Error())
		os.Exit(1)
	}
}

func healthcheck() int {
	addr := os.Getenv("AB_EDGE_HTTP_ADDR")
	if addr == "" {
		addr = ":8088"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 1
	}
	if host == "" || host == "::" || strings.HasPrefix(host, "0.") {
		host = "127.0.0.1"
	}
	c := http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}
