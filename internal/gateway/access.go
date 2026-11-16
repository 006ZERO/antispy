package gateway

import (
	"crypto/subtle"
	"net/http"
)

func (g *Gateway) guard(next http.Handler) http.Handler {
	var slots chan struct{}
	if g.cfg.MaxInFlight > 0 {
		slots = make(chan struct{}, g.cfg.MaxInFlight)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chat := r.URL.Path == "/v1/chat/completions"
		if g.cfg.ClientToken != "" && r.URL.Path != "/healthz" {
			w.Header().Set("Cache-Control", "no-store")
			if chat {
				if !equalToken(r.Header.Get("X-Antispy-Client-Token"), g.cfg.ClientToken) {
					writeErr(w, 401, "unauthorized", "A valid Anti-Spy client token is required.")
					return
				}
			} else {
				user, token, ok := r.BasicAuth()
				if !ok || user != "operator" || !equalToken(token, g.cfg.OperatorToken) {
					w.Header().Set("WWW-Authenticate", `Basic realm="Anti-Spy operator"`)
					writeErr(w, 401, "unauthorized", "Anti-Spy operator access is required.")
					return
				}
				if r.URL.Path == "/api/reset" && r.Method == http.MethodPost &&
					r.Header.Get("X-Antispy-Operator-Action") != "reset" {
					writeErr(w, 403, "forbidden", "An operator reset header is required.")
					return
				}
			}
		}

		workspace := r.URL.Path == "/api/scan" || r.URL.Path == "/api/payroll/compare" || r.URL.Path == "/api/policy/simulate" || r.URL.Path == "/api/documents/extract"
		if slots != nil && r.Method == http.MethodPost && (chat || workspace) {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				w.Header().Set("Retry-After", "1")
				writeErr(w, 429, "overloaded", "The gateway is busy. Retry shortly.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func equalToken(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (g *Gateway) requestLimit(defaultLimit int64) int64 {
	if g.cfg.MaxRequestBytes > 0 && g.cfg.MaxRequestBytes < defaultLimit {
		return g.cfg.MaxRequestBytes
	}
	return defaultLimit
}
