package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"

	"github.com/gju-team/antispy/internal/outscan"
	"github.com/gju-team/antispy/internal/vault"
)

const maxReplyBytes = 8 << 20
const maxEventBytes = 256 << 10

// parseTextReply validates the entire envelope before any of it is forwarded.
func parseTextReply(body []byte, streaming bool) (map[string]any, bool) {
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return nil, false
	}
	choices, ok := obj["choices"].([]any)
	if !ok {
		return nil, false
	}
	for key, value := range obj {
		switch key {
		case "choices":
		case "id", "model", "system_fingerprint", "service_tier", "object":
			if _, ok := value.(string); !ok && value != nil {
				return nil, false
			}
		case "created":
			if !nonnegativeInteger(value) {
				return nil, false
			}
		case "usage":
			if value != nil && !validUsage(value) {
				return nil, false
			}
		case "obfuscation":
			if _, ok := value.(string); !streaming || !ok {
				return nil, false
			}
			delete(obj, key) // Provider padding carries no answer text.
		default:
			return nil, false
		}
	}
	if len(choices) == 0 && (!streaming || obj["usage"] == nil) {
		return nil, false
	}
	messageKey := "message"
	if streaming {
		messageKey = "delta"
	}
	for _, value := range choices {
		choice, ok := value.(map[string]any)
		if !ok || !validTextChoice(choice, messageKey) {
			return nil, false
		}
	}
	return obj, true
}

func nonnegativeInteger(value any) bool {
	number, ok := value.(float64)
	return ok && number >= 0 && number <= float64(1<<53-1) && number == math.Trunc(number)
}

func validUsage(value any) bool {
	usage, ok := value.(map[string]any)
	if !ok {
		return false
	}
	for key, value := range usage {
		switch key {
		case "prompt_tokens", "completion_tokens", "total_tokens":
			if !nonnegativeInteger(value) {
				return false
			}
		case "prompt_tokens_details", "completion_tokens_details":
			details, ok := value.(map[string]any)
			if !ok && value != nil {
				return false
			}
			for key, count := range details {
				switch key {
				case "cached_tokens", "audio_tokens", "reasoning_tokens", "accepted_prediction_tokens", "rejected_prediction_tokens":
					if !nonnegativeInteger(count) {
						return false
					}
				default:
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func validTextChoice(choice map[string]any, messageKey string) bool {
	message, ok := choice[messageKey].(map[string]any)
	if !ok {
		return false
	}
	if messageKey == "message" {
		if _, ok := message["content"].(string); !ok {
			return false
		}
	}
	for key, value := range message {
		switch key {
		case "role":
			if value != "assistant" {
				return false
			}
		case "content":
			if _, ok := value.(string); !ok && value != nil {
				return false
			}
		case "refusal":
			if value != nil && value != "" {
				return false
			}
		case "annotations":
			items, ok := value.([]any)
			if value != nil && (!ok || len(items) != 0) {
				return false
			}
		case "audio", "function_call", "tool_calls":
			if value != nil {
				return false
			}
			delete(message, key)
		default:
			return false
		}
	}
	for key, value := range choice {
		switch key {
		case messageKey:
		case "index":
			if !nonnegativeInteger(value) || value.(float64) > 127 {
				return false
			}
		case "finish_reason":
			switch value {
			case nil, "stop", "length", "content_filter":
			default:
				return false
			}
		case "logprobs":
			if value != nil {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// relaySSE reads complete events within both limits. Failed streams discard
// any buffered text and emit only a gateway-generated error.
func relaySSE(w http.ResponseWriter, body io.Reader, v *vault.Vault, sc *outscan.Scanner) (counts map[string]int, action string, status int) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	rl := &relay{w: w, v: v, sc: sc, states: map[int]*chState{}}
	flusher, _ := w.(http.Flusher)
	rl.flush = func() {
		if flusher != nil {
			flusher.Flush()
		}
	}
	remaining := &io.LimitedReader{R: body, N: maxReplyBytes + 1}
	reader := bufio.NewReaderSize(remaining, maxEventBytes)
	var data bytes.Buffer
	frameBytes := 0
	started := false
	sawReply := false
	timedOut := false
	defer func() {
		if action == "" && len(counts) > 0 {
			action = "REDACT"
		}
	}()
	for {
		line, err := reader.ReadSlice('\n')
		frameBytes += len(line)
		if err != nil || frameBytes > maxEventBytes || remaining.N+int64(reader.Buffered()) <= 0 {
			timedOut = errors.Is(err, context.DeadlineExceeded)
			break
		}
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if len(line) > 0 {
			if field, value, _ := bytes.Cut(line, []byte(":")); bytes.Equal(field, []byte("data")) {
				data.Write(bytes.TrimPrefix(value, []byte(" ")))
				data.WriteByte('\n')
			}
			continue
		}

		frameBytes = 0
		payload := bytes.TrimSpace(data.Bytes())
		if len(payload) == 0 {
			data.Reset()
			continue
		}
		if bytes.Equal(payload, []byte("[DONE]")) {
			if !sawReply {
				break
			}
			if !rl.finishAll() {
				fmt.Fprint(w, "data: [DONE]\n\n")
				rl.flush()
			}
			return rl.counts, rl.action, http.StatusOK
		}
		obj, ok := parseTextReply(payload, true)
		if !ok {
			break
		}
		data.Reset()
		sawReply = true
		if blocked, drop := rl.rewrite(obj); blocked {
			return rl.counts, rl.action, http.StatusOK
		} else if drop {
			continue
		}
		encoded, _ := json.Marshal(obj)
		if _, err := fmt.Fprintf(w, "data: %s\n\n", encoded); err != nil {
			return rl.counts, rl.action, http.StatusBadGateway
		}
		started = true
		rl.flush()
	}
	status = http.StatusBadGateway
	message := "Model stream ended early or returned unsupported data."
	if timedOut {
		status, message = http.StatusGatewayTimeout, "Model stream timed out."
	}
	if !started {
		writeErr(w, status, "upstream_error", message)
		return rl.counts, rl.action, status
	}
	dataError, _ := json.Marshal(map[string]any{"error": map[string]string{
		"code": "upstream_error", "message": message,
	}})
	fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", dataError)
	rl.flush()
	return rl.counts, rl.action, status
}
