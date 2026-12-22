package proxy

import (
	"log/slog"
	"net/http"
	"time"
)

// statusRecorder wraps a ResponseWriter to remember the status code and the
// number of body bytes written, for the access log.
//
// It implements Unwrap so http.ResponseController (which the reverse proxy
// uses to flush streamed responses) still reaches the real writer's Flush,
// Hijack and deadline methods.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
	client string // name of the authenticated client, if any
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

// Flush is implemented directly as well, for callers that type-assert
// http.Flusher instead of using a ResponseController.
func (s *statusRecorder) Flush() {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	_ = http.NewResponseController(s.ResponseWriter).Flush()
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// logAccess writes one line per request once the response is complete, and
// records the request in the metrics.
//
// The query string is left out on purpose: some clients put API keys in it.
// Health checks are logged at debug level so frequent probes do not drown
// the log at the default level.
func (g *gateway) logAccess(r *http.Request, rec *statusRecorder, start time.Time) {
	elapsed := time.Since(start)
	status := rec.status
	if status == 0 {
		// The handler returned without writing anything: net/http sends 200.
		status = http.StatusOK
	}
	level := slog.LevelInfo
	if r.URL.Path == HealthPath {
		level = slog.LevelDebug
	} else {
		// Health probes are left out of the metrics too: they would skew
		// the request rate and the latency histogram.
		g.cfg.Metrics.observeRequest(status, rec.Header().Get(ActionHeader), elapsed)
	}
	attrs := []slog.Attr{
		slog.String("request_id", RequestID(r.Context())),
		slog.String("method", r.Method),
		slog.String("path", r.URL.Path),
		slog.Int("status", status),
		slog.Int64("bytes", rec.bytes),
		slog.Float64("duration_ms", float64(elapsed.Microseconds())/1000),
	}
	if rec.client != "" {
		attrs = append(attrs, slog.String("client", rec.client))
	}
	g.cfg.Logger.LogAttrs(r.Context(), level, "request", attrs...)
}
