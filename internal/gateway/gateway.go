// Package gateway is the OpenAI-compatible front door.
//
//	prompt:  normalize -> detect -> decide -> (redact | route local | block) -> forward
//	reply:   output-scan -> restore placeholders -> client
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gju-team/antispy/internal/audit"
	"github.com/gju-team/antispy/internal/demosession"
	"github.com/gju-team/antispy/internal/detect"
	"github.com/gju-team/antispy/internal/docclass"
	"github.com/gju-team/antispy/internal/outscan"
	"github.com/gju-team/antispy/internal/policy"
	"github.com/gju-team/antispy/internal/semantic"
	"github.com/gju-team/antispy/internal/vault"
	"github.com/gju-team/antispy/web"
)

type Gateway struct {
	cfg      Config
	det      *detect.Engine
	pol      policy.Policy
	out      *outscan.Scanner // nil when output scanning is disabled
	log      *audit.Log
	demoLogs demosession.Store[*audit.Log]
	client   *http.Client
	sem      *semantic.Tier // nil when the semantic tier is off
	semErr   policy.Action  // what to do when the semantic tier fails: ALLOW | ROUTE_LOCAL | BLOCK
	cls      *docclass.Tier // nil when the document classifier is off
	clsErr   policy.Action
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
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	g := &Gateway{cfg: cfg, det: det, pol: pol, out: outscan.New(det, outPol), log: log, client: client, semErr: policy.Allow}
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
				Timeout: time.Duration(sc.TimeoutMS) * time.Millisecond, MinLen: sc.MinLen, Client: client, RequireEntities: cfg.StrictText})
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
				Timeout: time.Duration(cc.TimeoutMS) * time.Millisecond, MinLen: cc.MinLen, Client: client})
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

func (g *Gateway) requestLog(r *http.Request) *audit.Log {
	if !g.cfg.PublicDemo {
		return g.log
	}
	newLog := func() *audit.Log {
		log, _ := audit.NewWithLimit("", 100)
		return log
	}
	id := r.Header.Get(demosession.Header)
	if !demosession.Valid(id) {
		return newLog()
	}
	return g.demoLogs.Get(id, newLog)
}

func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", g.chat)
	mux.HandleFunc("POST /api/scan", g.scan)
	mux.HandleFunc("POST /api/documents/extract", g.extractDocument)
	mux.HandleFunc("POST /api/payroll/compare", g.comparePayroll)
	mux.HandleFunc("POST /api/policy/simulate", g.simulatePolicy)
	mux.HandleFunc("GET /api/policy/types", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, g.policyTypes())
	})
	mux.HandleFunc("GET /api/events", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, g.requestLog(r).Recent(100))
	})
	mux.HandleFunc("GET /api/stats", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, g.requestLog(r).Stats())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
	// Only the machine itself may reset the counters, so people on the network cannot.
	mux.HandleFunc("POST /api/reset", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			writeErr(w, 403, "forbidden", "counters can only be reset from the machine running Anti-Spy")
			return
		}
		g.requestLog(r).Reset()
		writeJSON(w, 200, map[string]string{"status": "reset"})
	})
	for _, page := range []struct {
		path, contentType string
		content           []byte
	}{
		{"GET /{$}", "text/html; charset=utf-8", web.Workspace},
		{"GET /chat", "text/html; charset=utf-8", web.Workspace},
		{"GET /views/dashboard", "text/html; charset=utf-8", web.Index},
		{"GET /views/chat", "text/html; charset=utf-8", web.Chat},
		{"GET /analysis", "text/html; charset=utf-8", web.Analysis},
		{"GET /policy", "text/html; charset=utf-8", web.Policy},
		{"GET /assets/console.css", "text/css; charset=utf-8", web.ConsoleCSS},
		{"GET /assets/console.js", "text/javascript; charset=utf-8", web.ConsoleJS},
	} {
		mux.HandleFunc(page.path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", page.contentType)
			w.Write(page.content)
		})
	}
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

const (
	deliveryHeader      = "X-Antispy-Delivery"
	deliveryNotSent     = "not_sent"
	deliveryUnconfirmed = "unconfirmed"
	deliveryResponded   = "upstream_responded"
)

func (g *Gateway) chat(w http.ResponseWriter, r *http.Request) {
	t0 := time.Now()
	h := w.Header()
	h.Set(deliveryHeader, deliveryNotSent)
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.requestLimit(8<<20)))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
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
	oversized, valid := strictTextRequest(req)
	if !valid {
		h.Set("X-Antispy-Action", string(policy.Block))
		h.Set("X-Antispy-Route", "none")
		writeErr(w, 400, "unsupported_request", "Anti-Spy accepts text-only chat messages and supported generation options.")
		return
	}
	stream, _ := req["stream"].(bool)
	requestLog := g.requestLog(r)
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
			w.Header().Set("X-Antispy-Reason", "inspection_limit")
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
	ev := audit.Event{Time: t0, User: user, Action: string(action), Route: route, Delivery: deliveryNotSent, Entities: counts,
		Total: total, DetectMicros: detectUS, SemanticMillis: semMS + clsMS, Stream: stream, Reason: strings.Join(reasons, "; ")}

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
		requestLog.Add(ev)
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
		var texts []string
		mapTexts(req, func(s string) string {
			texts = append(texts, s)
			return s
		})
		v = vault.New(texts...)
		mapTexts(req, func(s string) string {
			fs, ok := found[s] // exactly what was counted above, semantic findings included
			if !ok {
				fs = g.det.Scan(s)
			}
			return v.Redact(s, fs)
		})
		h.Set("X-Antispy-Placeholders", entitySummary(v.PlaceholderCounts()))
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
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	// Bound writes too, including streams whose client stops reading.
	controller := http.NewResponseController(w)
	deadline, _ := ctx.Deadline()
	if controller.SetWriteDeadline(deadline.Add(time.Second)) == nil {
		defer controller.SetWriteDeadline(time.Time{})
	}
	fail := func(status int, message string) {
		ev.Status, ev.TotalMillis = status, time.Since(t0).Milliseconds()
		requestLog.Add(ev)
		writeErr(w, status, "upstream_error", message)
	}
	ureq, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(base, "/")+"/chat/completions", bytes.NewReader(out))
	if err != nil {
		fail(502, "bad upstream URL")
		return
	}
	ureq.Header.Set("Content-Type", "application/json")
	if route == "cloud" {
		if id := r.Header.Get(demosession.Header); g.cfg.PublicDemo && base == demosession.CloudURL && demosession.Valid(id) {
			ureq.Header.Set(demosession.Header, id)
		}
		// Browser requests can carry the operator's Basic credentials.
		if a := r.Header.Get("Authorization"); strings.EqualFold(strings.SplitN(a, " ", 2)[0], "Bearer") {
			ureq.Header.Set("Authorization", a)
		}
	}
	// A transport error can occur after the endpoint has read the request.
	ev.Delivery = deliveryUnconfirmed
	h.Set(deliveryHeader, ev.Delivery)
	resp, err := g.client.Do(ureq)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			fail(504, "Model server timed out.")
		} else {
			fail(502, "Cannot reach "+route+" model server.")
		}
		return
	}
	defer resp.Body.Close()
	ev.Delivery = deliveryResponded
	h.Set(deliveryHeader, ev.Delivery)
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		fail(502, "Upstream redirects are disabled.")
		return
	}
	if resp.StatusCode != http.StatusOK {
		fail(502, "Model server returned an unsuccessful response.")
		return
	}
	ev.Status = resp.StatusCode

	// Cloud reply scanning precedes placeholder restoration.
	sc := g.out
	if route != "cloud" {
		sc = nil
	}
	contentType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if contentType == "text/event-stream" {
		ev.OutEntities, ev.OutAction, ev.Status = relaySSE(w, resp.Body, v, sc)
	} else {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes+1))
		if err != nil || len(body) > maxReplyBytes {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				fail(504, "Model server timed out.")
			} else {
				fail(502, "Model response could not be read within the reply limit.")
			}
			return
		}
		obj, ok := parseTextReply(body, false)
		if !ok {
			fail(502, "Model server returned an unsupported text reply.")
			return
		}
		if sc != nil {
			ev.OutEntities, ev.OutAction = scanReplyJSON(obj, sc)
			if ev.OutAction != "" {
				h.Set("X-Antispy-Out-Action", ev.OutAction)
			}
		}
		if v != nil {
			for _, choice := range obj["choices"].([]any) {
				message := choice.(map[string]any)["message"].(map[string]any)
				message["content"] = v.Restore(message["content"].(string))
			}
		}
		h.Set("Content-Type", "application/json")
		h.Set("X-Content-Type-Options", "nosniff")
		writeJSON(w, http.StatusOK, obj)
	}
	ev.TotalMillis = time.Since(t0).Milliseconds()
	requestLog.Add(ev)
}

// scanReplyJSON scans the validated message content in place.
func scanReplyJSON(obj map[string]any, sc *outscan.Scanner) (map[string]int, string) {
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
	return counts, action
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

// rewrite processes the validated text choices in one SSE event.
func (rl *relay) rewrite(obj map[string]any) (blocked, drop bool) {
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
				return true, false
			}
			text = t
		}
		if finishing { // release held-back text BEFORE the finish chunk, so clients that stop at finish_reason lose nothing
			t, res := st.finish()
			rl.counts = merge(rl.counts, res.Counts)
			if res.Blocked {
				rl.block(idx, res.BlockedType)
				return true, false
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
		// an event is worth sending if it carries text, ends the choice, or carries a role
		if text != "" || finishing || delta["role"] != nil {
			keep = true
		}
		changed = true
	}
	return false, changed && !keep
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

// scan powers the dashboard playground: it shows the decision and a redacted
// preview for a piece of text without contacting any model.
func (g *Gateway) scan(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text string `json:"text"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, g.requestLimit(1<<20)))
	err := decoder.Decode(&in)
	if err == nil {
		err = decoder.Decode(new(any))
		if err == nil {
			err = errors.New("unexpected second JSON value")
		} else if errors.Is(err, io.EOF) {
			err = nil
		}
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, 413, "request_too_large", "Request exceeds the configured size limit.")
		} else {
			writeErr(w, 400, "invalid_request", "Expected one JSON object containing text.")
		}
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
		"redacted":    vault.New(in.Text).Redact(in.Text, fs),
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
	draft := vault.New(text).Redact(text, keys)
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
