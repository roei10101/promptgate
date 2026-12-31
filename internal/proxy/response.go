package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// CanaryMode decides what the gateway does with a response that contains a
// system-prompt canary.
type CanaryMode string

const (
	// CanaryBlock withholds the response (or the rest of a streamed one).
	CanaryBlock CanaryMode = "block"
	// CanaryMonitor logs the leak and lets the response through.
	CanaryMonitor CanaryMode = "monitor"
)

// ParseCanaryMode converts a command-line value into a CanaryMode.
func ParseCanaryMode(s string) (CanaryMode, error) {
	switch m := CanaryMode(strings.ToLower(strings.TrimSpace(s))); m {
	case CanaryBlock, CanaryMonitor:
		return m, nil
	default:
		return "", fmt.Errorf("unknown canary mode %q (want block or monitor)", s)
	}
}

// errCanaryLeak stops copying a response that was already partly sent when
// a canary turns up in it; the reverse proxy then aborts the connection.
var errCanaryLeak = errors.New("response contains a system-prompt canary")

// errUpgradeUnscannable refuses an upstream's switch to another protocol.
// The reverse proxy hijacks the connection for a 101 answer whatever its
// status is changed to, so only an error keeps it from doing that.
var errUpgradeUnscannable = errors.New("an upgraded connection cannot be scanned for canaries")

// scanResponse is the reverse proxy's ModifyResponse hook when canaries are
// configured. Bodies up to MaxBodyBytes are read in full and withheld when
// they leak a canary; larger ones are scanned as they pass through.
func (g *gateway) scanResponse(resp *http.Response) error {
	if resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// The body is a two-way connection, such as a websocket. Reading it
		// here would wait for its end before the client gets any answer.
		g.logUnscannable(resp, errUpgradeUnscannable.Error())
		if g.cfg.Uninspectable == UninspectableReject {
			return errUpgradeUnscannable
		}
		return nil
	}
	if isEventStream(resp.Header.Get("Content-Type")) {
		resp.Body = g.newEventGuard(resp)
		if g.cfg.CanaryMode == CanaryBlock {
			// The error event that may end the stream changes its length.
			resp.Header.Del("Content-Length")
			resp.ContentLength = -1
		}
		return nil
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		// The gateway does not ask for compression, so the upstream sent it
		// anyway; the body cannot be searched as it is.
		return g.unscannableResponse(resp, "unsupported Content-Encoding "+strconv.Quote(enc))
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, g.cfg.MaxBodyBytes+1))
	if err != nil {
		return fmt.Errorf("read upstream response: %w", err)
	}
	m := newCanaryMatcher(g.cfg.Canaries)
	if int64(len(body)) > g.cfg.MaxBodyBytes {
		resp.Body = &leakGuard{
			src:    resp.Body,
			buf:    body,
			m:      m,
			block:  g.cfg.CanaryMode == CanaryBlock,
			onLeak: func() { g.logCanaryLeak(resp, true) },
		}
		return nil
	}
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if !m.feed(body) {
		return nil
	}
	g.logCanaryLeak(resp, false)
	if g.cfg.CanaryMode == CanaryBlock {
		g.withholdResponse(resp, "promptgate_canary_leak", "response withheld: it contains a system-prompt canary")
	}
	return nil
}

// unscannableResponse applies the policy for bodies that cannot be
// inspected to a response.
func (g *gateway) unscannableResponse(resp *http.Response, reason string) error {
	g.logUnscannable(resp, reason)
	if g.cfg.Uninspectable == UninspectableReject {
		_ = resp.Body.Close()
		g.withholdResponse(resp, "promptgate_uninspectable", "response rejected: "+reason)
	}
	return nil
}

func (g *gateway) logUnscannable(resp *http.Response, reason string) {
	r := resp.Request
	g.cfg.Logger.Warn("response could not be scanned for canaries", "request_id", RequestID(r.Context()),
		"policy", string(g.cfg.Uninspectable), "method", r.Method, "path", r.URL.Path, "reason", reason)
}

func (g *gateway) logCanaryLeak(resp *http.Response, streamed bool) {
	r := resp.Request
	recorderOf(r.Context()).canaryLeak = true
	g.cfg.Logger.Warn("system-prompt canary in response", "request_id", RequestID(r.Context()),
		"action", string(g.cfg.CanaryMode), "method", r.Method, "path", r.URL.Path,
		"status", resp.StatusCode, "streamed", streamed)
	g.cfg.Metrics.observeCanaryLeak(g.cfg.CanaryMode, streamed)
}

// withholdResponse replaces an upstream response, before anything of it is
// sent, with a 502 error in the gateway's usual envelope.
func (g *gateway) withholdResponse(resp *http.Response, kind, message string) {
	ctx := resp.Request.Context()
	body, _ := json.Marshal(errorBody{Error: errorDetail{Type: kind, Message: message, RequestID: RequestID(ctx)}})
	body = append(body, '\n')

	action := "blocked"
	if kind == "promptgate_uninspectable" {
		action = "rejected"
	}
	// The recorder's header is the one sent to the client.
	rec := recorderOf(ctx)
	rec.errorType = kind
	rec.Header().Set(ActionHeader, action)
	resp.StatusCode = http.StatusBadGateway
	resp.Status = strconv.Itoa(http.StatusBadGateway) + " " + http.StatusText(http.StatusBadGateway)
	resp.Header = http.Header{"Content-Type": {"application/json"}}
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.ContentLength = int64(len(body))
	resp.Body = io.NopCloser(bytes.NewReader(body))
}

// leakGuard scans a body as it is copied to the client. buf holds bytes
// already read from src. In block mode it stops at the read that completes
// a canary, so the rest of the body, and the canary's last byte, never
// leave the gateway.
type leakGuard struct {
	src    io.ReadCloser
	buf    []byte
	m      *canaryMatcher
	block  bool
	onLeak func()
	leaked bool
}

func (l *leakGuard) Read(p []byte) (int, error) {
	var (
		n   int
		err error
	)
	if len(l.buf) > 0 {
		n = copy(p, l.buf)
		l.buf = l.buf[n:]
	} else {
		n, err = l.src.Read(p)
	}
	if n > 0 && !l.leaked && l.m.feed(p[:n]) {
		l.leaked = true
		l.onLeak()
		if l.block {
			return 0, errCanaryLeak
		}
	}
	return n, err
}

func (l *leakGuard) Close() error { return l.src.Close() }

// eventGuard scans a server-sent event stream one event at a time. The
// generated text of each event is fed to the matcher, so a canary spread
// over many token events is still found. Every event is passed on whole as
// soon as it is complete, which does not delay a stream that the upstream
// flushes per event.
//
// In block mode the event that completes a canary is replaced with an
// "error" event and the stream ends there. Events before it, which may
// hold the start of the canary, have already been sent.
type eventGuard struct {
	src     io.ReadCloser
	m       *canaryMatcher
	block   bool
	onLeak  func()
	errorEv []byte

	chunk   []byte
	pending []byte // bytes read but not yet a whole line
	event   []byte // lines of the event being assembled
	out     []byte // whole events ready for the client
	err     error  // returned once out is drained
	leaked  bool
}

func (g *gateway) newEventGuard(resp *http.Response) *eventGuard {
	ctx := resp.Request.Context()
	data, _ := json.Marshal(map[string]any{
		"type": "error",
		"error": errorDetail{
			Type:      "promptgate_canary_leak",
			Message:   "stream stopped: it contains a system-prompt canary",
			RequestID: RequestID(ctx),
		},
	})
	return &eventGuard{
		src:     resp.Body,
		m:       newCanaryMatcher(g.cfg.Canaries),
		block:   g.cfg.CanaryMode == CanaryBlock,
		onLeak:  func() { g.logCanaryLeak(resp, true) },
		errorEv: []byte("event: error\ndata: " + string(data) + "\n\n"),
		chunk:   make([]byte, 32<<10),
	}
}

func (e *eventGuard) Read(p []byte) (int, error) {
	for len(e.out) == 0 {
		if e.err != nil {
			return 0, e.err
		}
		n, err := e.src.Read(e.chunk)
		e.pending = append(e.pending, e.chunk[:n]...)
		e.splitEvents()
		if err != nil && e.err == nil {
			// Pass on an unterminated last event as it is.
			e.emit(append(e.event, e.pending...))
			e.event, e.pending = nil, nil
			e.err = err
		}
	}
	n := copy(p, e.out)
	e.out = e.out[n:]
	return n, nil
}

func (e *eventGuard) Close() error { return e.src.Close() }

// splitEvents moves every whole line from pending into the current event,
// and emits the event at the blank line that ends it.
func (e *eventGuard) splitEvents() {
	for e.err == nil {
		i := bytes.IndexByte(e.pending, '\n')
		if i < 0 {
			return
		}
		line := e.pending[:i+1]
		e.pending = e.pending[i+1:]
		e.event = append(e.event, line...)
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			e.emit(e.event)
			e.event = nil
		}
	}
}

func (e *eventGuard) emit(ev []byte) {
	if len(ev) == 0 {
		return
	}
	if !e.leaked && e.m.feed(eventGeneratedText(ev)) {
		e.leaked = true
		e.onLeak()
		if e.block {
			e.out = append(e.out, e.errorEv...)
			e.err = io.EOF
			return
		}
	}
	e.out = append(e.out, ev...)
}

// eventGeneratedText returns the generated text in one server-sent event:
// the text fields of its JSON data (see eventText), or the data itself when
// it is not JSON.
func eventGeneratedText(ev []byte) []byte {
	var data []byte
	lines := 0
	for _, line := range bytes.Split(ev, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		value, ok := bytes.CutPrefix(line, []byte("data:"))
		if !ok {
			continue
		}
		if lines > 0 {
			data = append(data, '\n')
		}
		data = append(data, bytes.TrimPrefix(value, []byte(" "))...)
		lines++
	}
	if len(data) == 0 || string(data) == "[DONE]" {
		return nil
	}
	if text, ok := eventText(data); ok {
		return text
	}
	return data
}

// isEventStream reports whether a Content-Type names server-sent events.
func isEventStream(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	return strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream")
}
