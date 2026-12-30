package proxy

import (
	"fmt"
	"net/http"

	"github.com/roei10101/promptgate/internal/budget"
)

// withinBudget counts a request against client's daily budgets, and answers
// 429 when one of them is used up. Like withinRate it runs before the body is
// read.
func (g *gateway) withinBudget(w http.ResponseWriter, r *http.Request, client string) bool {
	over, wait := g.cfg.Budget.Take(client)
	if over == budget.None {
		return true
	}
	g.cfg.Logger.Warn("client over its daily budget", "request_id", RequestID(r.Context()),
		"client", client, "budget", string(over), "method", r.Method, "path", r.URL.Path)
	w.Header().Set("Retry-After", retryAfterSeconds(wait))
	// The OpenAI and Anthropic SDKs try a 429 again after a few seconds when
	// Retry-After is longer than they care to wait. This stops them.
	w.Header().Set("X-Should-Retry", "false")
	w.Header().Set(ActionHeader, "rejected")
	writeError(w, r, http.StatusTooManyRequests, "promptgate_budget_exhausted",
		fmt.Sprintf("this client's %s budget for today is used up", over), nil)
	return false
}
