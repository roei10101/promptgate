package proxy

import (
	"net/http"
	"strconv"
	"time"

	"github.com/roei10101/promptgate/internal/metrics"
)

// Metrics are the gateway's Prometheus metrics. A nil *Metrics records
// nothing, so the gateway works the same without them.
type Metrics struct {
	requests       *metrics.CounterVec
	findings       *metrics.CounterVec
	upstreamErrors *metrics.CounterVec
	canaryLeaks    *metrics.CounterVec
	tokens         *metrics.CounterVec
	duration       *metrics.HistogramVec
}

// NewMetrics registers the gateway's metrics in r.
//
// Label values come from small fixed sets (status codes, actions, detector
// names), never from request data, so a client cannot blow up the number
// of series.
func NewMetrics(r *metrics.Registry) *Metrics {
	m := &Metrics{
		requests: r.NewCounterVec("promptgate_requests_total",
			"Requests handled, by response status code and the action the gateway took (none when it did not act).",
			"code", "action"),
		findings: r.NewCounterVec("promptgate_findings_total",
			"Sensitive values found in request bodies, by detector and the mode that applied to it.",
			"detector", "mode"),
		upstreamErrors: r.NewCounterVec("promptgate_upstream_errors_total",
			"Requests that failed because the upstream API could not be reached."),
		canaryLeaks: r.NewCounterVec("promptgate_canary_leaks_total",
			"Responses that contained a system-prompt canary, by canary mode and whether the response was streamed.",
			"mode", "streamed"),
		tokens: r.NewCounterVec("promptgate_tokens_total",
			"Tokens used, as the upstream reported them or estimated where it did not, by direction (input or output).",
			"direction"),
		duration: r.NewHistogramVec("promptgate_request_duration_seconds",
			"Time from receiving a request to finishing its response, including streamed responses.",
			metrics.DefaultDurationBuckets),
	}
	// Rare events start at 0 instead of being absent until the first one:
	// Prometheus sees no increase in a series that appears with the value 1.
	m.upstreamErrors.Add(0)
	m.observeTokens(tokenUsage{})
	for _, mode := range []CanaryMode{CanaryBlock, CanaryMonitor} {
		for _, streamed := range []bool{false, true} {
			m.canaryLeaks.Add(0, string(mode), strconv.FormatBool(streamed))
		}
	}
	return m
}

// actions the gateway reports in the ActionHeader; anything else is
// reported as "none" so the label keeps a fixed set of values.
var knownActions = map[string]bool{
	"blocked": true, "redacted": true, "monitored": true, "rejected": true, "uninspected": true,
}

func (m *Metrics) observeRequest(status int, action string, elapsed time.Duration) {
	if m == nil {
		return
	}
	if !knownActions[action] {
		action = "none"
	}
	m.requests.Inc(strconv.Itoa(status), action)
	m.duration.Observe(elapsed.Seconds())
}

func (m *Metrics) observeFindings(violations []Violation, modeFor func(string) Mode) {
	if m == nil {
		return
	}
	for _, v := range violations {
		m.findings.Inc(v.Detector, string(modeFor(v.Detector)))
	}
}

func (m *Metrics) observeUpstreamError() {
	if m == nil {
		return
	}
	m.upstreamErrors.Inc()
}

func (m *Metrics) observeCanaryLeak(mode CanaryMode, streamed bool) {
	if m == nil {
		return
	}
	m.canaryLeaks.Inc(string(mode), strconv.FormatBool(streamed))
}

func (m *Metrics) observeTokens(u tokenUsage) {
	if m == nil {
		return
	}
	m.tokens.Add(float64(u.input), "input")
	m.tokens.Add(float64(u.output), "output")
}

// Handler serves the registry in the text exposition format. It is meant
// for a separate listener (see -metrics-addr), not the proxied port, so
// clients of the gateway cannot read it and no upstream path is shadowed.
func Handler(r *metrics.Registry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", metrics.ContentType)
		if req.Method == http.MethodHead {
			return
		}
		_, _ = r.WriteTo(w)
	})
}
