// The relay makes the mock's loopback receiver reachable by the Cloudflare
// Worker. The Worker authenticates requests before forwarding them here.
package main

import (
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"
)

func main() {
	target := &url.URL{Scheme: "http", Host: "127.0.0.1:9001"}
	receiver := httputil.NewSingleHostReverseProxy(target)
	mux := http.NewServeMux()
	mux.Handle("GET /{$}", receiver)
	mux.Handle("GET /api/received", receiver)
	mux.Handle("POST /api/reset", receiver)

	address := ":9003"
	var handler http.Handler = mux
	if os.Getenv("ANTISPY_HOSTED_DEMO") == "1" {
		address, handler = hostedDemo(mux)
	}

	server := &http.Server{
		Addr:              address,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
