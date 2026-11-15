package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"

	"github.com/gju-team/antispy/internal/demosession"
)

// hostedDemo serves both backends on a single port for hosts such as Render.
func hostedDemo(receiver http.Handler) (string, http.Handler) {
	password := os.Getenv("DEMO_PASSWORD")
	publicDemo := os.Getenv("ANTISPY_PUBLIC_DEMO") == "1"
	clientToken := os.Getenv("ANTISPY_CLIENT_TOKEN")
	operatorToken := os.Getenv("ANTISPY_OPERATOR_TOKEN")
	if clientToken == "" || operatorToken == "" || clientToken == operatorToken {
		log.Fatal("hosted demo requires two distinct gateway tokens")
	}
	if !publicDemo && (len(password) < 24 || password == clientToken || password == operatorToken) {
		log.Fatal("private hosted demo requires a distinct password of at least 24 characters")
	}
	passwordHash := sha256.Sum256([]byte(password))
	port := os.Getenv("PORT")
	if port == "" {
		port = "10000"
	}

	target := &url.URL{Scheme: "http", Host: "127.0.0.1:8080"}
	gateway := &httputil.ReverseProxy{Rewrite: func(request *httputil.ProxyRequest) {
		request.SetURL(target)
		request.Out.Header.Del("Authorization")
		request.Out.Header.Del("X-Antispy-Client-Token")
		if request.In.URL.Path == "/v1/chat/completions" {
			request.Out.Header.Set("X-Antispy-Client-Token", clientToken)
		} else {
			request.Out.SetBasicAuth("operator", operatorToken)
		}
	}}
	routes := http.NewServeMux()
	routes.Handle("/receiver/", http.StripPrefix("/receiver", receiver))
	routes.Handle("/", gateway)

	return ":" + port, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
			gateway.ServeHTTP(w, r)
			return
		}
		if !publicDemo {
			user, supplied, ok := r.BasicAuth()
			suppliedHash := sha256.Sum256([]byte(supplied))
			if !ok || user != "tester" || subtle.ConstantTimeCompare(passwordHash[:], suppliedHash[:]) != 1 {
				w.Header().Set("WWW-Authenticate", `Basic realm="Anti-Spy Demo"`)
				http.Error(w, "Demo sign-in required.", http.StatusUnauthorized)
				return
			}
		}
		if r.Method == http.MethodPost && !sameOrigin(r) {
			http.Error(w, "Cross-origin requests are blocked.", http.StatusForbidden)
			return
		}
		r.Header.Del("Authorization")
		r.Header.Del("X-Antispy-Client-Token")
		r.Header.Del(demosession.Header)
		if publicDemo {
			id, err := browserSession(w, r)
			if err != nil {
				http.Error(w, "Could not start a demo session.", http.StatusServiceUnavailable)
				return
			}
			r.Header.Set(demosession.Header, id)
		}
		r.Header.Del("Cookie")
		routes.ServeHTTP(w, r)
	})
}

func browserSession(w http.ResponseWriter, r *http.Request) (string, error) {
	const cookieName = "__Host-antispy-demo"
	if cookie, err := r.Cookie(cookieName); err == nil && demosession.Valid(cookie.Value) {
		return cookie.Value, nil
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(random[:])
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: id, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	return id, nil
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	return err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") && parsed.Host == r.Host
}
