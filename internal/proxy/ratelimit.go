package proxy

import (
	"net/http"
	"strconv"
	"time"
)

// withinRate counts a request against client's rate limit, and answers 429
// when the client is over it.
//
// It runs before the body is read, so that a client over its limit cannot
// keep the gateway busy scanning.
func (g *gateway) withinRate(w http.ResponseWriter, r *http.Request, client string) bool {
	ok, wait := g.cfg.RateLimiter.Allow(client)
	if ok {
		return true
	}
	g.cfg.Logger.Warn("client over its rate limit", "request_id", RequestID(r.Context()),
		"client", client, "method", r.Method, "path", r.URL.Path)
	w.Header().Set("Retry-After", retryAfterSeconds(wait))
	w.Header().Set(ActionHeader, "rejected")
	writeError(w, r, http.StatusTooManyRequests, "promptgate_rate_limited",
		"the gateway's request limit for this client is used up", nil)
	return false
}

// retryAfterSeconds writes wait as a Retry-After header, which is in whole
// seconds. Rounding down would send the client back too early, to be refused
// again.
func retryAfterSeconds(wait time.Duration) string {
	return strconv.FormatInt(int64((wait+time.Second-1)/time.Second), 10)
}
