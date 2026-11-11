package gateway

import "math"

// The names tier reads at most 6,000 bytes of each text segment.
const strictTextLimit = 6000

// strictTextRequest accepts the text-only subset the gateway can inspect in full.
func strictTextRequest(req map[string]any) (oversized, valid bool) {
	model, ok := req["model"].(string)
	if !ok || model == "" {
		return false, false
	}
	messages, ok := req["messages"].([]any)
	if !ok || len(messages) == 0 {
		return false, false
	}
	for _, value := range messages {
		message, ok := value.(map[string]any)
		if !ok || len(message) != 2 {
			return false, false
		}
		switch message["role"] {
		case "system", "developer", "user", "assistant":
		default:
			return false, false
		}
		content, ok := message["content"].(string)
		if !ok {
			return false, false
		}
		oversized = oversized || len(content) > strictTextLimit
	}
	for key, value := range req {
		switch key {
		case "model", "messages":
		case "stream":
			if _, ok := value.(bool); !ok {
				return false, false
			}
		case "max_tokens", "max_completion_tokens":
			number, ok := value.(float64)
			if !ok || number < 1 || number > math.MaxInt32 || math.Trunc(number) != number {
				return false, false
			}
		case "temperature", "top_p":
			if _, ok := value.(float64); !ok {
				return false, false
			}
		default:
			return false, false
		}
	}
	return oversized, true
}
