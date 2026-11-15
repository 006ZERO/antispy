// Package demosession scopes hosted showcase state to a browser.
package demosession

import (
	"encoding/hex"
	"sync"
)

const Header = "X-Antispy-Demo-Session"
const CloudURL = "http://127.0.0.1:9001/v1"
const maxSessions = 64

func Valid(id string) bool {
	if len(id) != 32 {
		return false
	}
	var raw [16]byte
	_, err := hex.Decode(raw[:], []byte(id))
	return err == nil
}

// Store holds a bounded number of sessions. The oldest entry is evicted first.
type Store[T any] struct {
	mu    sync.Mutex
	items map[string]T
	order []string
}

func (s *Store[T]) Get(id string, create func() T) T {
	s.mu.Lock()
	defer s.mu.Unlock()
	if value, ok := s.items[id]; ok {
		return value
	}
	if s.items == nil {
		s.items = make(map[string]T)
	}
	if len(s.order) == maxSessions {
		delete(s.items, s.order[0])
		s.order = s.order[1:]
	}
	value := create()
	s.items[id] = value
	s.order = append(s.order, id)
	return value
}
