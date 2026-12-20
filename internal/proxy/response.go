package proxy

import (
	"bytes"
	"context"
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

type responseHeaderKey struct{}

// withResponseHeader lets the response hook reach the header that will be
// sent to the client, to replace the action recorded for the request.
func withResponseHeader(r *http.Request, h http.Header) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), responseHeaderKey{}, h))
}

// scanResponse is the reverse proxy's ModifyResponse hook when canaries are
// configured. Bodies up to MaxBodyBytes are read in full and withheld when
// they leak a canary; larger ones are scanned as they pass through.
func (g *gateway) scanResponse(resp *http.Response) error {
	if resp.Body == nil || resp.Body == http.NoBody {
		return nil
	}
	if isEventStream(resp.Header.Get("Content-Type")) {
		// Streamed responses are not scanned yet.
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
	r := resp.Request
	g.cfg.Logger.Warn("response could not be scanned for canaries", "request_id", RequestID(r.Context()),
		"policy", string(g.cfg.Uninspectable), "method", r.Method, "path", r.URL.Path, "reason", reason)
	if g.cfg.Uninspectable == UninspectableReject {
		_ = resp.Body.Close()
		g.withholdResponse(resp, "promptgate_uninspectable", "response rejected: "+reason)
	}
	return nil
}

func (g *gateway) logCanaryLeak(resp *http.Response, streamed bool) {
	r := resp.Request
	g.cfg.Logger.Warn("system-prompt canary in response", "request_id", RequestID(r.Context()),
		"action", string(g.cfg.CanaryMode), "method", r.Method, "path", r.URL.Path,
		"status", resp.StatusCode, "streamed", streamed)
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
	if h, ok := ctx.Value(responseHeaderKey{}).(http.Header); ok {
		h.Set(ActionHeader, action)
	}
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

// isEventStream reports whether a Content-Type names server-sent events.
func isEventStream(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	return strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream")
}
