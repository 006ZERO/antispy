// Command antispy runs the Anti-Spy privacy proxy.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/gju-team/antispy/internal/audit"
	"github.com/gju-team/antispy/internal/gateway"
)

func main() {
	cfgPath := flag.String("config", "", "path to a JSON config file (optional; see config.example.json)")
	flag.Parse()

	cfg, err := gateway.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	lg, err := audit.NewWithLimit(cfg.AuditFile, cfg.AuditRecentLimit)
	if err != nil {
		log.Printf("audit file disabled (%v) - keeping the log in memory only", err)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           gateway.New(cfg, lg).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("Anti-Spy listening on %s  cloud=%s  local=%s (%s)", cfg.Listen, cfg.CloudBaseURL, cfg.LocalBaseURL, cfg.LocalModel)
	address := cfg.Listen
	if host, port, err := net.SplitHostPort(address); err == nil && host == "" {
		address = net.JoinHostPort("<this-host>", port)
	}
	log.Printf("API: http://%s/v1   dashboard: http://%s/", address, address)
	log.Fatal(srv.ListenAndServe())
}
