// Package proxy implements the gateway: a reverse proxy that inspects JSON
// request bodies on their way to an LLM API and blocks or redacts the ones
// that carry credentials.
package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/roei10101/promptgate/internal/audit"
	"github.com/roei10101/promptgate/internal/auth"
	"github.com/roei10101/promptgate/internal/budget"
	"github.com/roei10101/promptgate/internal/detect"
	"github.com/roei10101/promptgate/internal/ratelimit"
)

// Mode decides what the gateway does with a request that contains a finding.
type Mode string

const (
	// ModeBlock rejects the request with 403 and never contacts the upstream.
	ModeBlock Mode = "block"
	// ModeRedact replaces each finding with a marker and forwards the rest.
	ModeRedact Mode = "redact"
	// ModeMonitor logs the findings and forwards the request unchanged.
	ModeMonitor Mode = "monitor"
)

// ParseMode converts a command-line value into a Mode.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(s))); m {
	case ModeBlock, ModeRedact, ModeMonitor:
		return m, nil
	default:
		return "", fmt.Errorf("unknown mode %q (want block, redact or monitor)", s)
	}
}

// ParseDetectorModes parses per-detector modes written as a comma-separated
// list of name=mode pairs, e.g. "private_key=block,email_address=redact".
// An empty string yields a nil map. Detector names are checked later, by
// New, against the detectors actually configured.
func ParseDetectorModes(s string) (map[string]Mode, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	modes := make(map[string]Mode)
	for _, pair := range strings.Split(s, ",") {
		name, value, found := strings.Cut(pair, "=")
		name = strings.TrimSpace(name)
		if !found || name == "" {
			return nil, fmt.Errorf("invalid detector mode %q (want name=mode)", strings.TrimSpace(pair))
		}
		if _, dup := modes[name]; dup {
			return nil, fmt.Errorf("detector %q is given a mode twice", name)
		}
		m, err := ParseMode(value)
		if err != nil {
			return nil, fmt.Errorf("detector %q: %w", name, err)
		}
		modes[name] = m
	}
	return modes, nil
}

// Uninspectable decides what happens to a JSON request whose body the
// gateway cannot inspect: malformed JSON, or a compression it cannot undo.
type Uninspectable string

const (
	// UninspectableReject refuses the request (fail closed). It is the
	// default, because forwarding would let a client bypass the gateway
	// simply by sending a body it cannot read.
	UninspectableReject Uninspectable = "reject"
	// UninspectableForward forwards the body unchanged and logs a warning
	// (fail open), for upstreams that must keep working even then.
	UninspectableForward Uninspectable = "forward"
)

// ParseUninspectable converts a command-line value into an Uninspectable
// policy.
func ParseUninspectable(s string) (Uninspectable, error) {
	switch p := Uninspectable(strings.ToLower(strings.TrimSpace(s))); p {
	case UninspectableReject, UninspectableForward:
		return p, nil
	default:
		return "", fmt.Errorf("unknown policy %q for uninspectable bodies (want reject or forward)", s)
	}
}

// DefaultMaxBodyBytes is the largest request body the gateway will buffer.
const DefaultMaxBodyBytes = 10 << 20

// HealthPath is answered by the gateway itself and never forwarded.
const HealthPath = "/healthz"

// ActionHeader is set on responses to requests the gateway acted on.
const ActionHeader = "X-Promptgate-Action"

// Config configures a gateway handler.
type Config struct {
	// Upstream is the base URL of the LLM API, e.g. https://api.example.com.
	// It gets every request that none of the Routes matches.
	Upstream *url.URL
	// Routes send requests under a path prefix to other upstreams. The rest
	// of the configuration applies to them like to any other request.
	Routes []Route
	// Mode defaults to ModeBlock.
	Mode Mode
	// Uninspectable defaults to UninspectableReject.
	Uninspectable Uninspectable
	// Detectors defaults to detect.Secrets(). A route can have a set of its
	// own, and another one for tool results.
	Detectors []detect.Detector
	// ToolResultDetectors run in addition to Detectors, but only on the
	// tool results and documents inside a request (OpenAI tool messages,
	// Anthropic tool_result and document blocks, Gemini functionResponse
	// parts). It is meant for detect.Injection(), whose phrases are
	// suspicious in data the model reads but normal in a user's prompt.
	ToolResultDetectors []detect.Detector
	// DetectorModes overrides Mode for individual detectors, keyed by
	// detector name. A request is blocked if any of its findings is in
	// block mode; otherwise findings in redact mode are redacted and the
	// rest are only logged. A route can have modes of its own.
	DetectorModes map[string]Mode
	// AllowedModels, when non-empty, limits the "model" field of JSON
	// requests to these names; an entry ending in "*" is a prefix. Requests
	// for any other model are rejected before they reach the upstream.
	// Requests without a model field are not affected. A route can have a
	// list of its own.
	AllowedModels []string
	// Canaries, when non-empty, are searched for in upstream responses (see
	// ParseCanaries); a response that contains one is handled according to
	// CanaryMode. The gateway then stops asking the upstream for compressed
	// responses, so that it can read them.
	Canaries []string
	// CanaryMode defaults to CanaryBlock.
	CanaryMode CanaryMode
	// MaxBodyBytes defaults to DefaultMaxBodyBytes. It also bounds how much
	// of a response is held back while it is scanned for canaries.
	MaxBodyBytes int64
	// ClientKeys, when set, are the keys clients must present, in any of
	// the credential headers LLM SDKs use. Requests without a valid key are
	// answered with 401, and a gateway key is never forwarded upstream.
	ClientKeys *auth.Keys
	// RateLimiter, when set, limits how many requests each client may send;
	// the rest are answered with 429. It needs ClientKeys, which are what
	// tells clients apart.
	RateLimiter *ratelimit.Limiter
	// Budget, when set, limits what each client may use in a day; a client
	// that has used it up is answered with 429. It needs ClientKeys too.
	Budget *budget.Budget
	// UpstreamKey, when set, is the provider credential. The gateway sends
	// it with every request, in place of any credential the client sent,
	// so that clients never need to hold it.
	UpstreamKey string
	// UpstreamKeyHeader is the header for UpstreamKey: Authorization (the
	// default, sent as a bearer token), X-Api-Key, X-Goog-Api-Key or
	// Api-Key.
	UpstreamKeyHeader string
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Metrics, when set, counts requests, findings and upstream errors.
	Metrics *Metrics
	// Audit, when set, gets a record of every request except health checks.
	Audit *audit.Log
}

type gateway struct {
	cfg   Config
	proxy *httputil.ReverseProxy
}

// New returns the gateway's HTTP handler.
func New(cfg Config) (http.Handler, error) {
	if err := checkUpstream(cfg.Upstream); err != nil {
		return nil, err
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeBlock
	}
	if _, err := ParseMode(string(cfg.Mode)); err != nil {
		return nil, err
	}
	if cfg.Uninspectable == "" {
		cfg.Uninspectable = UninspectableReject
	}
	if _, err := ParseUninspectable(string(cfg.Uninspectable)); err != nil {
		return nil, err
	}
	if cfg.Detectors == nil {
		cfg.Detectors = detect.Secrets()
	}
	for _, c := range cfg.Canaries {
		if err := checkCanary(c); err != nil {
			return nil, err
		}
	}
	if cfg.CanaryMode == "" {
		cfg.CanaryMode = CanaryBlock
	}
	if _, err := ParseCanaryMode(string(cfg.CanaryMode)); err != nil {
		return nil, err
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.RateLimiter != nil && cfg.ClientKeys == nil {
		return nil, errors.New("a rate limit needs client keys to tell clients apart")
	}
	if cfg.Budget != nil && cfg.ClientKeys == nil {
		return nil, errors.New("a daily budget needs client keys to tell clients apart")
	}
	var err error
	if cfg.UpstreamKeyHeader, err = checkCredential(cfg.UpstreamKey, cfg.UpstreamKeyHeader); err != nil {
		return nil, err
	}
	if cfg.Routes, err = checkRoutes(cfg.Routes); err != nil {
		return nil, err
	}
	inheritDetectors(cfg.Routes, cfg.Detectors, cfg.ToolResultDetectors)
	sets := [][]detect.Detector{cfg.Detectors, cfg.ToolResultDetectors}
	for _, rt := range cfg.Routes {
		if err := checkRouteModes(rt); err != nil {
			return nil, fmt.Errorf("route %s: %w", rt.Prefix, err)
		}
		sets = append(sets, rt.Detectors, rt.ToolResultDetectors)
	}
	// The default modes hold on every route, so they may also name a
	// detector that only runs on one of them.
	if err := checkDetectorModes(cfg.DetectorModes, sets...); err != nil {
		return nil, err
	}
	inheritModes(cfg.Routes, cfg.Mode, cfg.DetectorModes)
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	g := &gateway{cfg: cfg}
	g.proxy = &httputil.ReverseProxy{
		// Rewrite (rather than Director) drops client-supplied forwarding
		// headers and does not add X-Forwarded-For, so the client's address
		// is not disclosed to a third-party API.
		Rewrite: func(pr *httputil.ProxyRequest) {
			g.routeFor(pr.In.URL).apply(pr)
			if len(cfg.Canaries) > 0 || g.countsTokens() {
				// Without an Accept-Encoding of ours, the transport asks for
				// gzip itself and hands back the decompressed body.
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		// Flush every write so streamed (server-sent event) completions
		// reach the client token by token.
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, errUpgradeUnscannable) {
				w.Header().Set(ActionHeader, "rejected")
				writeError(w, r, http.StatusBadGateway, "promptgate_uninspectable", "response rejected: "+err.Error(), nil)
				return
			}
			cfg.Logger.Error("upstream request failed", "request_id", RequestID(r.Context()),
				"method", r.Method, "upstream", r.URL.Host, "path", r.URL.Path, "error", err.Error())
			cfg.Metrics.observeUpstreamError()
			writeError(w, r, http.StatusBadGateway, "promptgate_upstream_error", "the upstream API could not be reached", nil)
		},
	}
	g.proxy.ModifyResponse = func(resp *http.Response) error {
		// The meter comes first, so that it also sees what the canary scan
		// withholds: the provider charges for it all the same.
		if g.countsTokens() {
			g.meterResponse(resp)
		}
		if len(cfg.Canaries) > 0 {
			return g.scanResponse(resp)
		}
		return nil
	}
	return g, nil
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	r, id := withRequestID(r)
	rec := &statusRecorder{ResponseWriter: w}
	w = rec
	r = withRecorder(r, rec)
	defer g.logAccess(r, rec, start)
	w.Header().Set(RequestIDHeader, id)

	if r.URL.Path == HealthPath {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`+"\n")
		return
	}

	if g.cfg.ClientKeys != nil {
		client, ok := g.authenticate(w, r)
		if !ok {
			return
		}
		rec.client = client
		if g.cfg.RateLimiter != nil && !g.withinRate(w, r, client) {
			return
		}
		if g.cfg.Budget != nil && !g.withinBudget(w, r, client) {
			return
		}
	}

	if r.Body != nil && r.Body != http.NoBody && isJSON(r.Header.Get("Content-Type")) {
		if done := g.inspect(w, r); done {
			return
		}
	}
	g.proxy.ServeHTTP(w, r)
}

// inspect buffers and scans a JSON request body, applying the configured
// mode. It reports true when it has already written the response.
func (g *gateway) inspect(w http.ResponseWriter, r *http.Request) (done bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.cfg.MaxBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "promptgate_body_too_large",
				fmt.Sprintf("request body exceeds the %d byte limit", g.cfg.MaxBodyBytes), nil)
			return true
		}
		writeError(w, r, http.StatusBadRequest, "promptgate_bad_request", "could not read the request body", nil)
		return true
	}

	// A compressed body would not parse as JSON, so decompress it first.
	// The upstream then receives the plain body: the Content-Encoding
	// header is dropped.
	switch enc := contentEncoding(r.Header); enc {
	case "":
	case "gzip":
		body, err = gunzip(body, g.cfg.MaxBodyBytes)
		switch {
		case errors.Is(err, errDecompressedTooLarge):
			writeError(w, r, http.StatusRequestEntityTooLarge, "promptgate_body_too_large",
				fmt.Sprintf("decompressed request body exceeds the %d byte limit", g.cfg.MaxBodyBytes), nil)
			return true
		case err != nil:
			writeError(w, r, http.StatusBadRequest, "promptgate_bad_request", "request body is not valid gzip", nil)
			return true
		}
		r.Header.Del("Content-Encoding")
	default:
		if g.uninspectable(w, r, http.StatusUnsupportedMediaType, "unsupported Content-Encoding "+strconv.Quote(enc)) {
			return true
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		return false
	}

	route := g.routeFor(r.URL)
	if allowed := route.AllowedModels; len(allowed) > 0 {
		for _, model := range requestModels(body) {
			if modelAllowed(allowed, model) {
				continue
			}
			g.cfg.Logger.Warn("model not allowed", "request_id", RequestID(r.Context()),
				"method", r.Method, "path", r.URL.Path, "model", model)
			w.Header().Set(ActionHeader, "blocked")
			writeError(w, r, http.StatusForbidden, "promptgate_model_not_allowed",
				fmt.Sprintf("model %q is not on the gateway's allow-list", model), nil)
			return true
		}
	}

	shouldRedact := func(detector string) bool { return route.modeFor(detector) == ModeRedact }
	violations, redacted, ok := inspectJSON(body, route.Detectors, route.ToolResultDetectors, shouldRedact)
	if !ok {
		if g.uninspectable(w, r, http.StatusBadRequest, "body is not a single valid JSON document") {
			return true
		}
	} else if len(violations) > 0 {
		sortViolations(violations)
		recorderOf(r.Context()).violations = violations
		action, blocking := route.decide(violations)
		g.cfg.Metrics.observeFindings(violations, route.modeFor)
		g.cfg.Logger.Warn("sensitive data in request", "request_id", RequestID(r.Context()),
			"action", string(action), "method", r.Method, "path", r.URL.Path,
			"detectors", detectorNames(violations), "findings", len(violations))

		switch action {
		case ModeBlock:
			w.Header().Set(ActionHeader, "blocked")
			writeError(w, r, http.StatusForbidden, "promptgate_blocked",
				"request blocked: it contains "+strings.Join(detectorNames(blocking), ", "), violations)
			return true
		case ModeRedact:
			body = redacted
			w.Header().Set(ActionHeader, "redacted")
		case ModeMonitor:
			w.Header().Set(ActionHeader, "monitored")
		}
	}

	if g.countsTokens() {
		recorderOf(r.Context()).promptSize = promptSize(body)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return false
}

// decide picks what happens to a request from the modes of its findings:
// block wins over redact, which wins over monitor. blocking holds the
// violations that caused a block.
func (rt Route) decide(violations []Violation) (action Mode, blocking []Violation) {
	action = ModeMonitor
	for _, v := range violations {
		switch rt.modeFor(v.Detector) {
		case ModeBlock:
			action = ModeBlock
			blocking = append(blocking, v)
		case ModeRedact:
			if action == ModeMonitor {
				action = ModeRedact
			}
		}
	}
	return action, blocking
}

// checkDetectorModes reports modes that are invalid or name a detector
// that is not configured, which would otherwise be silently ignored.
func checkDetectorModes(modes map[string]Mode, sets ...[]detect.Detector) error {
	known := make(map[string]bool)
	for _, set := range sets {
		for _, d := range set {
			known[d.Name()] = true
		}
	}
	for name, m := range modes {
		if !known[name] {
			return fmt.Errorf("detector mode for %q: no such detector is enabled", name)
		}
		if _, err := ParseMode(string(m)); err != nil {
			return fmt.Errorf("detector %q: %w", name, err)
		}
	}
	return nil
}

// checkRouteModes reports modes of a route that could not take effect.
func checkRouteModes(rt Route) error {
	if rt.Mode != "" {
		if _, err := ParseMode(string(rt.Mode)); err != nil {
			return err
		}
	}
	return checkDetectorModes(rt.DetectorModes, rt.Detectors, rt.ToolResultDetectors)
}

// uninspectable applies the configured policy to a body the gateway could
// not inspect. It reports true when it has rejected the request.
func (g *gateway) uninspectable(w http.ResponseWriter, r *http.Request, status int, reason string) (rejected bool) {
	g.cfg.Logger.Warn("request body could not be inspected", "request_id", RequestID(r.Context()),
		"policy", string(g.cfg.Uninspectable), "method", r.Method, "path", r.URL.Path, "reason", reason)
	if g.cfg.Uninspectable == UninspectableForward {
		w.Header().Set(ActionHeader, "uninspected")
		return false
	}
	w.Header().Set(ActionHeader, "rejected")
	writeError(w, r, status, "promptgate_uninspectable", "request rejected: "+reason, nil)
	return true
}

// isJSON reports whether a Content-Type names a JSON media type.
func isJSON(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

// sortViolations orders violations by path, then detector. JSON objects are
// walked in random order, so this keeps logs and responses deterministic.
func sortViolations(v []Violation) {
	sort.SliceStable(v, func(i, j int) bool {
		if v[i].Path != v[j].Path {
			return v[i].Path < v[j].Path
		}
		return v[i].Detector < v[j].Detector
	})
}

// detectorNames returns the distinct detector names in v, sorted.
func detectorNames(v []Violation) []string {
	seen := make(map[string]bool, len(v))
	var names []string
	for _, x := range v {
		if !seen[x.Detector] {
			seen[x.Detector] = true
			names = append(names, x.Detector)
		}
	}
	sort.Strings(names)
	return names
}

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Type      string      `json:"type"`
	Message   string      `json:"message"`
	RequestID string      `json:"request_id,omitempty"`
	Findings  []Violation `json:"findings,omitempty"`
}

// writeError writes an error in the {"error": {...}} envelope that LLM API
// clients already know how to surface. The request ID is included so a user
// who reports an error can be matched to the gateway's log lines.
func writeError(w http.ResponseWriter, r *http.Request, status int, kind, message string, findings []Violation) {
	recorderOf(r.Context()).errorType = kind
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorBody{Error: errorDetail{
		Type: kind, Message: message, RequestID: RequestID(r.Context()), Findings: findings,
	}})
}
