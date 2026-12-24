package proxy

import (
	"net/http"

	"github.com/roei10101/promptgate/internal/audit"
)

// audit adds the finished request to the audit log.
//
// The status and the outcome of a stream are only known at the end, when it
// is too late to refuse the request. So a record that cannot be written is
// reported in the ordinary log, and the gateway keeps serving.
func (g *gateway) audit(r *http.Request, rec *statusRecorder, status int) {
	if g.cfg.Audit == nil {
		return
	}
	action := rec.Header().Get(ActionHeader)
	if !knownActions[action] {
		action = "none"
	}
	if rec.canaryLeak {
		// The header of a streamed response is sent before the leak shows.
		if g.cfg.CanaryMode == CanaryBlock {
			action = "blocked"
		} else if action == "none" {
			action = "monitored"
		}
	}
	err := g.cfg.Audit.Append(audit.Event{
		RequestID:  RequestID(r.Context()),
		Client:     rec.client,
		Method:     r.Method,
		Path:       r.URL.Path,
		Status:     status,
		Action:     action,
		Error:      rec.errorType,
		Detectors:  detectorNames(rec.violations),
		Findings:   len(rec.violations),
		CanaryLeak: rec.canaryLeak,
	})
	if err != nil {
		g.cfg.Logger.Error("cannot write to the audit log", "request_id", RequestID(r.Context()), "error", err.Error())
	}
}
