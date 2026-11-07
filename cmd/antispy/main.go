// Command antispy runs the Anti-Spy privacy proxy.
package main

import (
	"flag"
	"log"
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
	lg, err := audit.New(cfg.AuditFile)
	if err != nil {
		log.Printf("audit file disabled (%v) - keeping the log in memory only", err)
	}

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           gateway.New(cfg, lg).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("Anti-Spy listening on %s  cloud=%s  local=%s (%s)", cfg.Listen, cfg.CloudBaseURL, cfg.LocalBaseURL, cfg.LocalModel)
	log.Printf("point your tools at http://<this-host>%s/v1   dashboard: http://<this-host>%s/", cfg.Listen, cfg.Listen)
	log.Fatal(srv.ListenAndServe())
}
