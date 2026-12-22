package proxy

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/auth"
	"github.com/roei10101/promptgate/internal/ratelimit"
)

// newLimiter allows two requests at once and then one a minute, so
// no request is earned back while a test runs.
func newLimiter(t *testing.T) *ratelimit.Limiter {
	t.Helper()
	l, err := ratelimit.New(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestClientOverItsRateLimitIsRefused(t *testing.T) {
	key, keys := clientKey(t)
	up := newUpstream(t)
	gw, logs := newGatewayWithCredentials(t, up, Config{ClientKeys: keys, RateLimiter: newLimiter(t)})
	headers := map[string]string{"Authorization": "Bearer " + key}

	for i := range 2 {
		if resp, body := postWithHeaders(t, gw+"/v1/chat/completions", headers); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: status = %d, body %s", i+1, resp.StatusCode, body)
		}
	}
	resp, body := postWithHeaders(t, gw+"/v1/chat/completions", headers)
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, `"type":"promptgate_rate_limited"`) {
		t.Errorf("status = %d, body %s", resp.StatusCode, body)
	}
	// One request a minute: 60s, less what the test itself took.
	if got, err := strconv.Atoi(resp.Header.Get("Retry-After")); err != nil || got < 1 || got > 60 {
		t.Errorf("Retry-After = %q, want 1 to 60", resp.Header.Get("Retry-After"))
	}
	if got := resp.Header.Get(ActionHeader); got != "rejected" {
		t.Errorf("%s = %q, want rejected", ActionHeader, got)
	}
	if got := len(up.seen()); got != 2 {
		t.Errorf("%d requests reached the upstream, want 2", got)
	}
	if line := waitForAccessLines(t, logs, 3)[2]; line["client"] != "billing" {
		t.Errorf("access log client = %v, want billing", line["client"])
	}
}

func TestRequestsWithoutAKeyDoNotUseUpARateLimit(t *testing.T) {
	key, keys := clientKey(t)
	gw, _ := newGatewayWithCredentials(t, newUpstream(t), Config{ClientKeys: keys, RateLimiter: newLimiter(t)})

	for range 5 {
		resp, _ := postWithHeaders(t, gw+"/v1/chat/completions", map[string]string{"X-Api-Key": auth.NewKey()})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", resp.StatusCode)
		}
	}
	if resp, _ := postWithHeaders(t, gw+"/v1/chat/completions", map[string]string{"X-Api-Key": key}); resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
}

func TestRateLimitNeedsClientKeys(t *testing.T) {
	_, err := New(Config{Upstream: &url.URL{Scheme: "https", Host: "api.example"}, RateLimiter: newLimiter(t)})
	if err == nil || !strings.Contains(err.Error(), "needs client keys") {
		t.Errorf("error = %v", err)
	}
}
