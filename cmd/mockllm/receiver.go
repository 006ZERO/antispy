package main

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"sync"

	"github.com/gju-team/antispy/internal/demosession"
)

//go:embed receiver.html
var receiverPage []byte

type receivedMessage struct {
	Request int    `json:"request"`
	Role    string `json:"role"`
	Text    string `json:"text"`
}

type receiver struct {
	mu       sync.Mutex
	requests int
	messages []receivedMessage
}

type captureStore struct {
	perBrowser bool
	shared     receiver
	sessions   demosession.Store[*receiver]
}

func (c *captureStore) forRequest(r *http.Request) *receiver {
	if !c.perBrowser {
		return &c.shared
	}
	id := r.Header.Get(demosession.Header)
	if !demosession.Valid(id) {
		return &receiver{}
	}
	return c.sessions.Get(id, func() *receiver { return &receiver{} })
}

func (r *receiver) record(messages []message) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.requests++
	for _, m := range messages {
		text, ok := m.Content.(string)
		if !ok {
			continue
		}
		if len(r.messages) == 10 {
			copy(r.messages, r.messages[1:])
			r.messages = r.messages[:9]
		}
		r.messages = append(r.messages, receivedMessage{r.requests, m.Role, text})
	}
}

func (c *captureStore) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(receiverPage)
	})
	mux.HandleFunc("GET /api/received", func(w http.ResponseWriter, req *http.Request) {
		r := c.forRequest(req)
		r.mu.Lock()
		defer r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(struct {
			Requests int               `json:"requests"`
			Messages []receivedMessage `json:"messages"`
		}{r.requests, append([]receivedMessage{}, r.messages...)})
	})
	mux.HandleFunc("POST /api/reset", func(w http.ResponseWriter, req *http.Request) {
		// A custom header keeps ordinary cross-origin forms from resetting the demo.
		if req.Header.Get("X-Antispy-Demo") != "reset" {
			http.Error(w, "missing reset header", http.StatusForbidden)
			return
		}
		r := c.forRequest(req)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.requests, r.messages = 0, nil
		w.WriteHeader(http.StatusNoContent)
	})
}
