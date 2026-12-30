package proxy

import (
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/auth"
	"github.com/roei10101/promptgate/internal/budget"
)

func newBudget(t *testing.T, limits budget.Limits) *budget.Budget {
	t.Helper()
	b, err := budget.New(limits)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestClientOverItsTokenBudgetIsRefused(t *testing.T) {
	key, keys := clientKey(t)
	served := 0
	gw, logs := canaryGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		served++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":60,"completion_tokens":20}}`)
	}, Config{ClientKeys: keys, Budget: newBudget(t, budget.Limits{Tokens: 100})})
	headers := map[string]string{"Authorization": "Bearer " + key}

	// 80 of 100 tokens are used after the first request, 160 after the
	// second one, which could not know.
	for i := range 2 {
		if resp, body := postWithHeaders(t, gw+"/v1/chat/completions", headers); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status = %d, body %s", i+1, resp.StatusCode, body)
		}
		waitForAccessLines(t, logs, i+1)
	}
	resp, body := postWithHeaders(t, gw+"/v1/chat/completions", headers)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, `"type":"promptgate_budget_exhausted"`) ||
		!strings.Contains(body, "token budget") {
		t.Errorf("status = %d, body %s", resp.StatusCode, body)
	}
	if got, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || got < 1 || got > 24*60*60 {
		t.Errorf("Retry-After = %q, want the seconds until midnight", resp.Header.Get("Retry-After"))
	}
	if got := resp.Header.Get("X-Should-Retry"); got != "false" {
		t.Errorf("X-Should-Retry = %q, want false", got)
	}
	if got := resp.Header.Get(ActionHeader); got != "rejected" {
		t.Errorf("%s = %q, want rejected", ActionHeader, got)
	}
	if served != 2 {
		t.Errorf("%d requests reached the upstream, want 2", served)
	}
	if !strings.Contains(logs.String(), `"msg":"client over its daily budget"`) {
		t.Errorf("no log line about the budget: %s", logs)
	}
}

func TestClientOverItsRequestBudgetIsRefused(t *testing.T) {
	key, keys := clientKey(t)
	gw, _ := newGatewayWithCredentials(t, newUpstream(t), Config{ClientKeys: keys, Budget: newBudget(t, budget.Limits{Requests: 1})})

	// Requests that fail authentication belong to no client.
	if resp, _ := postWithHeaders(t, gw+"/v1/chat/completions", map[string]string{"X-Api-Key": auth.NewKey()}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	headers := map[string]string{"X-Api-Key": key}
	if resp, _ := postWithHeaders(t, gw+"/v1/chat/completions", headers); resp.StatusCode != http.StatusOK {
		t.Errorf("first request: status = %d, want 200", resp.StatusCode)
	}
	resp, body := postWithHeaders(t, gw+"/v1/chat/completions", headers)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "request budget") {
		t.Errorf("second request: status = %d, body %s", resp.StatusCode, body)
	}
}

func TestBudgetNeedsClientKeys(t *testing.T) {
	_, err := New(Config{Upstream: &url.URL{Scheme: "https", Host: "api.example"}, Budget: newBudget(t, budget.Limits{Requests: 1})})
	if err == nil || !strings.Contains(err.Error(), "needs client keys") {
		t.Errorf("error = %v", err)
	}
}
