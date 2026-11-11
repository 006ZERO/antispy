// Package gateway is the OpenAI-compatible front door.
//
//	prompt:  normalize -> detect -> decide -> (redact | route local | block) -> forward
//	reply:   output-scan -> restore placeholders -> client
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gju-team/antispy/internal/audit"
	"github.com/gju-team/antispy/internal/detect"
	"github.com/gju-team/antispy/internal/docclass"
	"github.com/gju-team/antispy/internal/outscan"
	"github.com/gju-team/antispy/internal/policy"
	"github.com/gju-team/antispy/internal/semantic"
	"github.com/gju-team/antispy/internal/vault"
	"github.com/gju-team/antispy/web"
)

type Gateway struct {
	cfg    Config
	det    *detect.Engine
	pol    policy.Policy
	out    *outscan.Scanner // nil when output scanning is disabled
	log    *audit.Log
	client *http.Client
	sem    *semantic.Tier // nil when the semantic tier is off
	semErr policy.Action  // what to do when the semantic tier fails: ALLOW | ROUTE_LOCAL | BLOCK
	cls    *docclass.Tier // nil when the document classifier is off
	clsErr policy.Action
}

func New(cfg Config, log *audit.Log) *Gateway {
	pol := policy.Default()
	if cfg.Policy != nil {
		pol = *cfg.Policy
	}
	outPol := policy.DefaultOutput()
	if cfg.Output != nil {
		outPol = *cfg.Output
	}
	if cfg.LocalUnavailable == "" {
		cfg.LocalUnavailable = policy.Redact
	}
	det, err := detect.NewWithOptions(cfg.DetectOptions())
	if err != nil { // LoadConfig validates first; failing closed beats running without the rules
		panic("antispy: invalid detection config: " + err.Error())
	}
	pol.FlagTypes = det.FlagTypes()
	g := &Gateway{cfg: cfg, det: det, pol: pol, out: outscan.New(det, outPol), log: log, client: &http.Client{}, semErr: policy.Allow}
	var detectionClient *http.Client
	if cfg.StrictText {
		g.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		detectionClient = g.client
	}
	if sc := cfg.Semantic; sc != nil && sc.Enabled {
		base, model := sc.BaseURL, sc.Model
		if base == "" {
			base = cfg.LocalBaseURL
		}
		if model == "" {
			model = cfg.LocalModel
		}
		if base != "" {
			g.sem = semantic.New(semantic.Config{BaseURL: base, Model: model,
				Timeout: time.Duration(sc.TimeoutMS) * time.Millisecond, MinLen: sc.MinLen, Client: detectionClient, RequireEntities: cfg.StrictText})
		}
		if sc.OnError != "" {
			g.semErr = sc.OnError
		}
	}
	if cc := cfg.Classifier; cc != nil && cc.Enabled {
		base, model := cc.BaseURL, cc.Model
		if base == "" {
			base = cfg.LocalBaseURL
		}
		if model == "" {
			model = cfg.LocalModel
		}
		if base != "" {
			g.cls = docclass.New(docclass.Config{BaseURL: base, Model: model,
				Timeout: time.Duration(cc.TimeoutMS) * time.Millisecond, MinLen: cc.MinLen, Client: detectionClient})
		}
		g.clsErr = policy.Allow
		if cc.OnError != "" {
			g.clsErr = cc.OnError
		}
	}
	return g
}

// findings runs the fast rules and, if asked, the semantic tier, and merges them.
// On a semantic error it still returns the fast-rule findings.
func (g *Gateway) findings(ctx context.Context, s string, useSem bool) ([]detect.Finding, error) {
	fs := g.det.Scan(s)
	if !useSem || g.sem == nil {
		return fs, nil
	}
	sf, err := g.sem.Find(ctx, s)
	if err != nil {
		return fs, err
	}
	return detect.Merge(fs, sf), nil
}

// countFast counts findings per type with the fast rules only.
func (g *Gateway) countFast(req map[string]any) (map[string]int, int) {
	counts, total := map[string]int{}, 0
	mapTexts(req, func(s string) string {
		for _, f := range g.det.Scan(s) {
			counts[f.Type]++
			total++
		}
		return s
	})
	return counts, total
}

// countSemantic counts with the semantic tier included. found remembers each
// text's findings, so redaction later uses exactly what was counted here.
func (g *Gateway) countSemantic(ctx context.Context, req map[string]any) (counts map[string]int, total int, found map[string][]detect.Finding, err error) {
	counts, found = map[string]int{}, map[string][]detect.Finding{}
	mapTexts(req, func(s string) string {
		if err != nil {
			return s
		}
		var fs []detect.Finding
		if fs, err = g.findings(ctx, s, true); err != nil {
			return s
		}
		found[s] = fs
		for _, f := range fs {
			counts[f.Type]++
			total++
		}
		return s
	})
	return
}

func shortErr(err error) string {
	if err == context.DeadlineExceeded || strings.Contains(err.Error(), "deadline exceeded") {
		return "timeout"
	}
	s := err.Error()
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", g.chat)
	mux.HandleFunc("POST /api/scan", g.scan)
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, g.log.Recent(100)) })
	mux.HandleFunc("GET /api/stats", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, g.log.Stats()) })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	// Only the machine itself may reset the counters, so people on the network cannot.
	mux.HandleFunc("POST /api/reset", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			writeErr(w, 403, "forbidden", "counters can only be reset from the machine running Anti-Spy")
			return
		}
		g.log.Reset()
		writeJSON(w, 200, map[string]string{"status": "reset"})
	})
	mux.HandleFunc("GET /chat", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(web.Chat)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(web.Index)
	})
	return g.guard(mux)
}

// mapTexts applies fn to every text segment of a chat request body.
func mapTexts(req map[string]any, fn func(string) string) {
	msgs, _ := req["messages"].([]any)
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		switch c := mm["content"].(type) {
		case string:
			mm["content"] = fn(c)
		case []any:
			for _, p := range c {
				if pm, ok := p.(map[string]any); ok {
					if t, ok := pm["text"].(string); ok {
						pm["text"] = fn(t)
					}
				}
			}
		}
	}
}

func merge(dst, src map[string]int) map[string]int {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = map[string]int{}
	}
	for k, v := range src {
		dst[k] += v
	}
	return dst
}

func blockMsg(typ string) string {
	return "[Anti-Spy] This reply was withheld because it contained a " + typ + "."
}

func (g *Gateway) chat(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.requestLimit(8<<20)))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) && (g.cfg.StrictText || g.cfg.MaxRequestBytes > 0) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request exceeds the configured size limit.")
			return
		}
		writeErr(w, 400, "invalid_request", "cannot read request body")
		return
	}
	var req map[string]any
	if err := json.Unmarshal(raw, &req); err != nil {
		writeErr(w, 400, "invalid_request", "body is not valid JSON")
		return
	}
	oversized := false
	if g.cfg.StrictText {
		var valid bool
		oversized, valid = strictTextRequest(req)
		if !valid {
			w.Header().Set("X-Antispy-Action", string(policy.Block))
			w.Header().Set("X-Antispy-Route", "none")
			writeErr(w, 400, "unsupported_request", "Strict text mode accepts text-only chat messages and supported generation options.")
			return
		}
	}
	stream, _ := req["stream"].(bool)
	user := r.Header.Get("X-Antispy-User")
	if user == "" || g.cfg.StrictText || g.cfg.ClientToken != "" {
		user = "anonymous"
	}

	// 1. detect with the fast rules (read-only pass), then decide
	counts, total := g.countFast(req)
	dec := g.pol.Decide(counts)
	if g.cfg.StrictText && (dec.Action == policy.Allow || dec.Action == policy.Redact) {
		switch {
		case oversized:
			dec.Action = policy.RouteLocal
			dec.Reasons = append(dec.Reasons, "text exceeds the model inspection limit")
		case g.cls == nil || g.sem == nil:
			dec.Action = policy.Block
			dec.Reasons = append(dec.Reasons, "required local detection tier unavailable")
		}
	}
	detectUS := time.Since(t0).Microseconds()

	// 1a. document classifier (code, financial, legal, HR) on the LOCAL model
	clsMS, clsNote := int64(0), ""
	if g.cls != nil && (dec.Action == policy.Allow || dec.Action == policy.Redact) {
		ts := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), g.cls.Timeout())
		docs, err := g.countDocs(ctx, req)
		cancel()
		clsMS = time.Since(ts).Milliseconds()
		if err != nil {
			clsNote = "document classifier skipped (" + shortErr(err) + ")"
			if g.cfg.StrictText {
				dec.Action = policy.Block
			} else if g.clsErr == policy.RouteLocal || g.clsErr == policy.Block {
				dec.Action = g.clsErr
				clsNote += " -> " + string(g.clsErr)
			}
		} else if len(docs) > 0 {
			for t, n := range docs {
				counts[t] += n
				total += n
			}
			dec = g.pol.Decide(counts)
		}
	}

	// 1b. semantic tier (names, organisations) on the LOCAL model. Only worth
	// running if it can still change the outcome: a prompt already going local
	// or blocked gains nothing from it.
	var (
		semMS int64
		found map[string][]detect.Finding
		note  string
	)
	if g.sem != nil && (dec.Action == policy.Allow || dec.Action == policy.Redact) {
		ts := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), g.sem.Timeout())
		c2, t2, f2, err := g.countSemantic(ctx, req)
		cancel()
		semMS = time.Since(ts).Milliseconds()
		if err != nil {
			note = "semantic tier skipped (" + shortErr(err) + ")"
			if g.cfg.StrictText {
				dec.Action = policy.Block
			} else if g.semErr == policy.RouteLocal || g.semErr == policy.Block {
				dec.Action = g.semErr // fail closed, as configured
				note += " -> " + string(g.semErr)
			}
		} else {
			counts, total, found = c2, t2, f2
			dec = g.pol.Decide(counts)
		}
	}

	// 2. act on the decision
	action, route := dec.Action, "cloud"
	reasons := dec.Reasons
	if note != "" {
		reasons = append(reasons, note)
	}
	if clsNote != "" {
		reasons = append(reasons, clsNote)
	}
	if action == policy.RouteLocal {
		if g.cfg.LocalBaseURL == "" {
			action = g.cfg.LocalUnavailable
			if g.cfg.StrictText {
				action = policy.Block
			}
			reasons = append(reasons, "no local model configured -> "+string(action))
			// A document-level finding (source code, a contract) has no span to
			// redact, so REDACT would send it to the cloud untouched. Block.
			for t, n := range counts {
				if n > 0 && g.pol.FlagTypes[t] && action == policy.Redact {
					action = policy.Block
					reasons = append(reasons, t+" cannot be redacted -> BLOCK")
					break
				}
			}
		} else {
			route = "local"
		}
	}
	ev := audit.Event{Time: t0, User: user, Action: string(action), Route: route, Entities: counts,
		Total: total, DetectMicros: detectUS, SemanticMillis: semMS + clsMS, Stream: stream, Reason: strings.Join(reasons, "; ")}

	h := w.Header()
	h.Set("X-Antispy-Action", string(action))
	h.Set("X-Antispy-Entities", entitySummary(counts))
	if g.cfg.StrictText {
		h.Set("Server-Timing", fmt.Sprintf("inspection;dur=%.3f", time.Since(t0).Seconds()*1000))
	}

	// 3a. block
	if action == policy.Block {
		ev.Route, ev.Status = "none", 400
		h.Set("X-Antispy-Route", "none")
		ev.TotalMillis = time.Since(t0).Milliseconds()
		g.log.Add(ev)
		message := "Request blocked by Anti-Spy policy: it contains " + entitySummary(counts) + ". Remove the sensitive data and retry."
		if total == 0 && g.cfg.StrictText {
			message = "Request blocked because Anti-Spy could not complete the required local checks."
		}
		if r.Header.Get("X-Antispy-Retry-Draft") == "1" && counts[detect.TypeAPIKey] > 0 && counts[detect.TypePrivateKey] == 0 {
			if draft := g.apiKeyRetryDraft(req); draft != "" {
				w.Header().Set("Cache-Control", "no-store")
				writeJSON(w, 400, map[string]any{"error": map[string]string{
					"message": message, "type": "antispy_blocked", "code": "antispy_blocked", "retry_draft": draft,
				}})
				return
			}
		}
		writeErr(w, 400, "antispy_blocked", message)
		return
	}

	// 3b. redact (cloud only; local gets the original text)
	var v *vault.Vault
	if action == policy.Redact {
		v = vault.New()
		mapTexts(req, func(s string) string {
			fs, ok := found[s] // exactly what was counted above, semantic findings included
			if !ok {
				fs = g.det.Scan(s)
			}
			return v.Redact(s, fs)
		})
	}

	base := g.cfg.CloudBaseURL
	if route == "local" {
		base = g.cfg.LocalBaseURL
		if g.cfg.LocalModel != "" {
			req["model"] = g.cfg.LocalModel
		}
		capLocalTokens(req, g.cfg.LocalMaxTokens)
	}
	h.Set("X-Antispy-Route", route)

	// 4. forward
	out, _ := json.Marshal(req)
	ureq, err := http.NewRequestWithContext(r.Context(), http.MethodPost,
		strings.TrimRight(base, "/")+"/chat/completions", bytes.NewReader(out))
	if err != nil {
		writeErr(w, 502, "upstream_error", "bad upstream URL")
		return
	}
	ureq.Header.Set("Content-Type", "application/json")
	if route == "cloud" { // never send the user's cloud key to the local server
		if a := r.Header.Get("Authorization"); a != "" {
			ureq.Header.Set("Authorization", a)
		}
	}
	resp, err := g.client.Do(ureq)
	if err != nil {
		ev.Status, ev.TotalMillis = 502, time.Since(t0).Milliseconds()
		g.log.Add(ev)
		writeErr(w, 502, "upstream_error", "cannot reach "+route+" model server")
		return
	}
	defer resp.Body.Close()
	if g.cfg.StrictText && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		ev.Status, ev.TotalMillis = 502, time.Since(t0).Milliseconds()
		g.log.Add(ev)
		writeErr(w, 502, "upstream_error", "Upstream redirects are disabled in strict text mode.")
		return
	}
	ev.Status = resp.StatusCode

	// 5. reply: output-scan FIRST, restore placeholders SECOND.
	// Only cloud replies are scanned: a local reply may legitimately echo the
	// user's own pasted secret, and it never left the network anyway.
	sc := g.out
	if route != "cloud" {
		sc = nil
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		ev.OutEntities, ev.OutAction = relaySSE(w, resp, v, sc)
	} else {
		body, _ := io.ReadAll(resp.Body)
		s := string(body)
		if sc != nil && resp.StatusCode == http.StatusOK {
			s, ev.OutEntities, ev.OutAction = scanReplyJSON(s, sc)
			if ev.OutAction != "" {
				h.Set("X-Antispy-Out-Action", ev.OutAction)
			}
		}
		if v != nil {
			s = v.RestoreJSON(s)
		}
		ct := resp.Header.Get("Content-Type")
		if ct == "" {
			ct = "application/json"
		}
		h.Set("Content-Type", ct)
		w.WriteHeader(resp.StatusCode)
		io.WriteString(w, s)
	}
	ev.TotalMillis = time.Since(t0).Milliseconds()
	g.log.Add(ev)
}

// scanReplyJSON scans choices[].message.content of a non-streaming reply.
// It returns the body untouched (byte for byte) when nothing needed doing.
func scanReplyJSON(body string, sc *outscan.Scanner) (string, map[string]int, string) {
	var obj map[string]any
	if json.Unmarshal([]byte(body), &obj) != nil {
		return body, nil, ""
	}
	var counts map[string]int
	action := ""
	choices, _ := obj["choices"].([]any)
	for _, c := range choices {
		cm, _ := c.(map[string]any)
		msg, _ := cm["message"].(map[string]any)
		content, ok := msg["content"].(string)
		if !ok {
			continue
		}
		res := sc.Text(content)
		counts = merge(counts, res.Counts)
		switch {
		case res.Blocked:
			msg["content"] = blockMsg(res.BlockedType)
			cm["finish_reason"] = "content_filter"
			action = "BLOCK"
		case res.Changed:
			msg["content"] = res.Text
			if action == "" {
				action = "REDACT"
			}
		}
	}
	if action == "" {
		return body, counts, ""
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return body, counts, ""
	}
	return string(b), counts, action
}

// ---------- streaming ----------

// chState is the per-choice pipeline: output scan, then placeholder restore.
type chState struct {
	scan *outscan.Stream
	rest *vault.Restorer
}

func (st *chState) push(content string) (string, outscan.Result) {
	text := content
	var res outscan.Result
	if st.scan != nil {
		if text, res = st.scan.Push(content); res.Blocked {
			return "", res
		}
	}
	if st.rest != nil {
		text = st.rest.Push(text)
	}
	return text, res
}

func (st *chState) finish() (string, outscan.Result) {
	text := ""
	var res outscan.Result
	if st.scan != nil {
		if text, res = st.scan.Flush(); res.Blocked {
			return "", res
		}
	}
	if st.rest != nil {
		text = st.rest.Push(text) + st.rest.Flush()
	}
	return text, res
}

type relay struct {
	w      http.ResponseWriter
	flush  func()
	v      *vault.Vault
	sc     *outscan.Scanner
	states map[int]*chState
	counts map[string]int
	action string
}

func (rl *relay) state(idx int) *chState {
	st := rl.states[idx]
	if st == nil {
		st = &chState{}
		if rl.sc != nil {
			st.scan = rl.sc.NewStream()
		}
		if rl.v != nil {
			st.rest = vault.NewRestorer(rl.v)
		}
		rl.states[idx] = st
	}
	return st
}

// block ends the stream with a content_filter message; nothing already held
// back is ever emitted.
func (rl *relay) block(idx int, typ string) {
	rl.action = "BLOCK"
	b, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
		"index": idx, "delta": map[string]any{"content": blockMsg(typ)}, "finish_reason": "content_filter"}}})
	fmt.Fprintf(rl.w, "data: %s\n\ndata: [DONE]\n\n", b)
	rl.flush()
}

// rewrite processes one SSE data payload. It returns blocked=true when the
// stream was terminated.
func (rl *relay) rewrite(payload, orig string) (line string, blocked, drop bool) {
	var obj map[string]any
	if json.Unmarshal([]byte(payload), &obj) != nil {
		return orig, false, false
	}
	choices, _ := obj["choices"].([]any)
	changed, keep := false, false
	for _, c := range choices {
		cm, _ := c.(map[string]any)
		if cm == nil {
			continue
		}
		delta, _ := cm["delta"].(map[string]any)
		content, hasContent := delta["content"].(string)
		finishing := cm["finish_reason"] != nil
		if !hasContent && !finishing {
			continue
		}
		idx := 0
		if f, ok := cm["index"].(float64); ok {
			idx = int(f)
		}
		st := rl.state(idx)
		text := ""
		if hasContent {
			t, res := st.push(content)
			rl.counts = merge(rl.counts, res.Counts)
			if res.Blocked {
				rl.block(idx, res.BlockedType)
				return "", true, false
			}
			text = t
		}
		if finishing { // release held-back text BEFORE the finish chunk, so clients that stop at finish_reason lose nothing
			t, res := st.finish()
			rl.counts = merge(rl.counts, res.Counts)
			if res.Blocked {
				rl.block(idx, res.BlockedType)
				return "", true, false
			}
			text += t
		}
		if delta == nil {
			delta = map[string]any{}
			cm["delta"] = delta
		}
		if hasContent || text != "" {
			delta["content"] = text
		}
		// an event is worth sending if it carries text, ends the choice, or has other fields (role, tool calls)
		if text != "" || finishing || len(delta) > 1 {
			keep = true
		}
		changed = true
	}
	if !changed {
		return orig, false, false
	}
	if !keep { // everything in it is being held back by the scanner: send nothing yet
		return "", false, true
	}
	b, err := json.Marshal(obj)
	if err != nil {
		return orig, false, false
	}
	return "data: " + string(b), false, false
}

// finishAll releases whatever is still held back. It returns true if that
// ended the stream with a block.
func (rl *relay) finishAll() bool {
	idxs := make([]int, 0, len(rl.states))
	for i := range rl.states {
		idxs = append(idxs, i)
	}
	sort.Ints(idxs)
	for _, i := range idxs {
		tail, res := rl.states[i].finish()
		rl.counts = merge(rl.counts, res.Counts)
		if res.Blocked {
			rl.block(i, res.BlockedType)
			return true
		}
		if tail != "" {
			b, _ := json.Marshal(map[string]any{"choices": []any{
				map[string]any{"index": i, "delta": map[string]any{"content": tail}}}})
			fmt.Fprintf(rl.w, "data: %s\n\n", b)
		}
	}
	return false
}

// relaySSE streams the upstream reply to the client: output scan, then restore,
// correct even when secrets or placeholders are split across events.
func relaySSE(w http.ResponseWriter, resp *http.Response, v *vault.Vault, sc *outscan.Scanner) (map[string]int, string) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	w.WriteHeader(resp.StatusCode)
	fl, _ := w.(http.Flusher)
	rl := &relay{w: w, v: v, sc: sc, states: map[int]*chState{}}
	rl.flush = func() {
		if fl != nil {
			fl.Flush()
		}
	}

	done, skipBlank := false, false
	scn := bufio.NewScanner(resp.Body)
	scn.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for scn.Scan() {
		line := scn.Text()
		if skipBlank && line == "" { // separator of an event we dropped
			skipBlank = false
			continue
		}
		if (v != nil || sc != nil) && strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if payload == "[DONE]" {
				if rl.finishAll() {
					return rl.counts, rl.action
				}
				done = true
			} else {
				var blocked, drop bool
				if line, blocked, drop = rl.rewrite(payload, line); blocked {
					return rl.counts, rl.action
				} else if drop {
					skipBlank = true
					continue
				}
			}
		}
		fmt.Fprintf(w, "%s\n", line)
		if line == "" {
			rl.flush()
		}
	}
	if !done && rl.finishAll() {
		return rl.counts, rl.action
	}
	rl.flush()
	if rl.action == "" && len(rl.counts) > 0 {
		rl.action = "REDACT"
	}
	return rl.counts, rl.action
}

// scan powers the dashboard playground: it shows the decision and a redacted
// preview for a piece of text without contacting any model.
func (g *Gateway) scan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, g.requestLimit(1<<20))).Decode(&in); err != nil {
		writeErr(w, 400, "invalid_request", "expected {\"text\": \"...\"}")
		return
	}
	t0 := time.Now()
	fs := g.det.Scan(in.Text)
	detectUS := time.Since(t0).Microseconds()
	counts := map[string]int{}
	for _, f := range fs {
		counts[f.Type]++
	}
	dec := g.pol.Decide(counts)
	var semMS int64
	semNote := ""
	semApplied := false
	if g.sem != nil && dec.Action != policy.Block {
		ctx, cancel := context.WithTimeout(r.Context(), g.sem.Timeout())
		ts := time.Now()
		sf, err := g.sem.Find(ctx, in.Text)
		cancel()
		semMS = time.Since(ts).Milliseconds()
		if err != nil {
			semNote = "semantic tier skipped (" + shortErr(err) + ")"
		} else {
			fs = detect.Merge(fs, sf)
			clear(counts)
			for _, f := range fs {
				counts[f.Type]++
			}
			dec = g.pol.Decide(counts)
			semApplied = true
		}
	}
	if g.cls != nil && (dec.Action == policy.Allow || dec.Action == policy.Redact) {
		ctx, cancel := context.WithTimeout(r.Context(), g.cls.Timeout())
		ts := time.Now()
		cf, err := g.cls.Classify(ctx, in.Text)
		cancel()
		semMS += time.Since(ts).Milliseconds()
		if err != nil {
			semNote = strings.TrimSpace(semNote + " document classifier skipped (" + shortErr(err) + ")")
		}
		for _, f := range cf {
			counts[f.Type]++
		}
		dec = g.pol.Decide(counts)
	}
	route := "cloud"
	switch dec.Action {
	case policy.RouteLocal:
		route = "local"
	case policy.Block:
		route = "none"
	}
	writeJSON(w, 200, map[string]any{
		"action":      dec.Action,
		"route":       route,
		"reasons":     dec.Reasons,
		"counts":      counts,
		"redacted":    vault.New().Redact(in.Text, fs),
		"detect_us":   detectUS,
		"semantic_ms": semMS,
		"semantic":    semApplied && semNote == "",
		"note":        semNote,
	})
}

func entitySummary(counts map[string]int) string {
	if len(counts) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, counts[k])
	}
	return strings.Join(parts, ",")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, typ, msg string) {
	writeJSON(w, code, map[string]any{"error": map[string]any{"message": msg, "type": typ, "code": typ}})
}

// apiKeyRetryDraft serves the single-message chat editor. Its vault is discarded
// immediately so the next request cannot restore the original API key.
func (g *Gateway) apiKeyRetryDraft(req map[string]any) string {
	messages, _ := req["messages"].([]any)
	if len(messages) != 1 {
		return ""
	}
	message, _ := messages[0].(map[string]any)
	text, ok := message["content"].(string)
	if !ok || message["role"] != "user" {
		return ""
	}
	findings := g.det.Scan(text)
	keys := findings[:0]
	for _, finding := range findings {
		if finding.Type == detect.TypeAPIKey && !finding.Flag {
			keys = append(keys, finding)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	draft := vault.New().Redact(text, keys)
	for _, finding := range g.det.Scan(draft) {
		if finding.Type == detect.TypeAPIKey || finding.Type == detect.TypePrivateKey {
			return ""
		}
	}
	return draft
}

// countDocs asks the document classifier about every text and returns the
// document-level types it found. found remembers them per text.
func (g *Gateway) countDocs(ctx context.Context, req map[string]any) (map[string]int, error) {
	out := map[string]int{}
	var err error
	mapTexts(req, func(s string) string {
		if err != nil {
			return s
		}
		var fs []detect.Finding
		if fs, err = g.cls.Classify(ctx, s); err == nil {
			for _, f := range fs {
				out[f.Type]++
			}
		}
		return s
	})
	return out, err
}

// capLocalTokens limits the reply length of a request sent to the local model.
// A smaller limit already set by the client is kept.
func capLocalTokens(req map[string]any, limit int) {
	if limit <= 0 {
		return
	}
	for _, k := range []string{"max_tokens", "max_completion_tokens"} {
		if v, ok := req[k].(float64); ok && v > 0 && int(v) <= limit {
			return // the client already asked for less
		}
	}
	req["max_tokens"] = limit
	delete(req, "max_completion_tokens")
}
