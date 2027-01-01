package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/detect"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRoutesPickTheUpstreamByPrefix(t *testing.T) {
	fallback, gemini, beta := newUpstream(t), newUpstream(t), newUpstream(t)
	gw, _ := newGatewayWithCredentials(t, fallback, Config{Routes: []Route{
		{Prefix: "/gemini", Upstream: mustURL(t, gemini.URL)},
		{Prefix: "/gemini/beta", Upstream: mustURL(t, beta.URL+"/base")},
	}})

	cases := []struct {
		path string
		up   *upstream
		want string
	}{
		{"/v1/chat/completions", fallback, "/v1/chat/completions"},
		{"/gemini/v1beta/models", gemini, "/v1beta/models"},
		{"/gemini", gemini, "/"},
		{"/gemini/beta/v1beta/models", beta, "/base/v1beta/models"},
		{"/gemini/v1/files/a%2Fb", gemini, "/v1/files/a/b"},
		{"/gemini-eu/v1beta/models", fallback, "/gemini-eu/v1beta/models"},
		{"/v1/gemini/messages", fallback, "/v1/gemini/messages"},
		{"/%67emini/v1beta/models", fallback, "/gemini/v1beta/models"},
	}
	for _, tc := range cases {
		before := len(tc.up.seen())
		if resp, body := postWithHeaders(t, gw+tc.path, nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status = %d: %s", tc.path, resp.StatusCode, body)
		}
		seen := tc.up.seen()
		if len(seen) != before+1 {
			t.Errorf("%s: did not reach the expected upstream", tc.path)
			continue
		}
		got := seen[len(seen)-1]
		if got.Path != tc.want {
			t.Errorf("%s: upstream path = %q, want %q", tc.path, got.Path, tc.want)
		}
		if host := mustURL(t, tc.up.URL).Host; got.Host != host {
			t.Errorf("%s: Host = %q, want %q", tc.path, got.Host, host)
		}
	}
}

// Escaping carries meaning: a%2Fb is one segment. It must survive the removal
// of the prefix.
func TestRouteKeepsTheEscapedPath(t *testing.T) {
	var got string
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.URL.EscapedPath()
	}))
	defer up.Close()
	gw, _ := newGatewayWithCredentials(t, newUpstream(t), Config{Routes: []Route{
		{Prefix: "/files", Upstream: mustURL(t, up.URL)},
	}})
	postWithHeaders(t, gw+"/files/v1/a%2Fb", nil)
	if got != "/v1/a%2Fb" {
		t.Errorf("upstream path = %q, want /v1/a%%2Fb", got)
	}
}

func TestRoutesNeverShareAnUpstreamKey(t *testing.T) {
	fallback, keyed, open := newUpstream(t), newUpstream(t), newUpstream(t)
	key, keys := clientKey(t)
	gw, _ := newGatewayWithCredentials(t, fallback, Config{
		ClientKeys:  keys,
		UpstreamKey: "default-credential",
		Routes: []Route{
			{Prefix: "/keyed", Upstream: mustURL(t, keyed.URL), UpstreamKey: "keyed-credential", UpstreamKeyHeader: "x-api-key"},
			{Prefix: "/open", Upstream: mustURL(t, open.URL)},
		},
	})
	for _, path := range []string{"/v1/x", "/keyed/v1/x", "/open/v1/x"} {
		resp, body := postWithHeaders(t, gw+path, map[string]string{
			"Authorization": "Bearer " + key, "Api-Key": "own-credential",
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status = %d: %s", path, resp.StatusCode, body)
		}
	}

	cases := []struct {
		name string
		up   *upstream
		want map[string]string
	}{
		{"default", fallback, map[string]string{"Authorization": "Bearer default-credential"}},
		{"with a key", keyed, map[string]string{"X-Api-Key": "keyed-credential"}},
		{"without a key", open, map[string]string{"Api-Key": "own-credential"}},
	}
	for _, tc := range cases {
		h := tc.up.seen()[0].Header
		for _, name := range credentialHeaders {
			if got := h.Get(name); got != tc.want[name] {
				t.Errorf("route %s: %s = %q, want %q", tc.name, name, got, tc.want[name])
			}
		}
	}
}

func TestRoutedRequestsAreInspected(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithCredentials(t, newUpstream(t), Config{Routes: []Route{
		{Prefix: "/other", Upstream: mustURL(t, up.URL)},
	}})
	resp, err := http.Post(gw+"/other/v1/x", "application/json", strings.NewReader(chatBody("AKIAIOSFODNN7EXAMPLE")))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || len(up.seen()) != 0 {
		t.Errorf("status = %d with %d upstream requests, want 403 and none", resp.StatusCode, len(up.seen()))
	}
}

func TestRouteCanHaveItsOwnModels(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithCredentials(t, up, Config{
		AllowedModels: []string{"default-model"},
		Routes: []Route{
			{Prefix: "/own", Upstream: mustURL(t, up.URL), AllowedModels: []string{"own-*"}},
			{Prefix: "/plain", Upstream: mustURL(t, up.URL)},
		},
	})
	cases := []struct {
		path, model string
		want        int
	}{
		{"/v1/x", "default-model", http.StatusOK},
		{"/v1/x", "own-model", http.StatusForbidden},
		{"/own/v1/x", "own-model", http.StatusOK},
		// The route's list replaces the default one instead of adding to it.
		{"/own/v1/x", "default-model", http.StatusForbidden},
		{"/plain/v1/x", "default-model", http.StatusOK},
		{"/plain/v1/x", "own-model", http.StatusForbidden},
	}
	for _, tc := range cases {
		resp, _ := post(t, gw+tc.path, "application/json", `{"model":"`+tc.model+`"}`)
		if resp.StatusCode != tc.want {
			t.Errorf("%s with %s: status = %d, want %d", tc.path, tc.model, resp.StatusCode, tc.want)
		}
	}
}

func TestRouteCanHaveItsOwnModes(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithCredentials(t, up, Config{
		Mode:          ModeBlock,
		DetectorModes: map[string]Mode{"aws_access_key_id": ModeRedact},
		Routes: []Route{
			{Prefix: "/plain", Upstream: mustURL(t, up.URL)},
			{Prefix: "/local", Upstream: mustURL(t, up.URL), Mode: ModeMonitor},
			{Prefix: "/strict", Upstream: mustURL(t, up.URL), DetectorModes: map[string]Mode{"aws_access_key_id": ModeBlock}},
			{Prefix: "/github", Upstream: mustURL(t, up.URL), DetectorModes: map[string]Mode{"github_token": ModeMonitor}},
		},
	})
	cases := []struct {
		path, secret, want string
	}{
		{"/v1/x", fakeGitHub, "blocked"},
		{"/v1/x", fakeAWS, "redacted"},
		{"/plain/v1/x", fakeGitHub, "blocked"},
		{"/plain/v1/x", fakeAWS, "redacted"},
		{"/local/v1/x", fakeGitHub, "monitored"},
		// A detector singled out for every request is not relaxed by the
		// mode of a route, only by naming it there.
		{"/local/v1/x", fakeAWS, "redacted"},
		{"/strict/v1/x", fakeAWS, "blocked"},
		{"/strict/v1/x", fakeGitHub, "blocked"},
		{"/github/v1/x", fakeGitHub, "monitored"},
		{"/github/v1/x", fakeAWS, "redacted"},
	}
	for _, tc := range cases {
		before := len(up.seen())
		resp, _ := post(t, gw+tc.path, "application/json", chatBody("key "+tc.secret))
		if got := resp.Header.Get(ActionHeader); got != tc.want {
			t.Errorf("%s with %.4s…: action = %q, want %q", tc.path, tc.secret, got, tc.want)
			continue
		}
		seen := up.seen()[before:]
		if forwarded := len(seen) == 1; forwarded == (tc.want == "blocked") {
			t.Errorf("%s with %.4s…: %s, but upstream saw %d requests", tc.path, tc.secret, tc.want, len(seen))
			continue
		}
		if tc.want != "blocked" && strings.Contains(seen[0].Body, tc.secret) != (tc.want == "monitored") {
			t.Errorf("%s with %.4s…: %s, but upstream got %s", tc.path, tc.secret, tc.want, seen[0].Body)
		}
	}
}

func TestRouteCanHaveItsOwnDetectors(t *testing.T) {
	up := newUpstream(t)
	none := []detect.Detector{}
	withPII := append(detect.Secrets(), detect.PII()...)
	gw, _ := newGatewayWithCredentials(t, up, Config{
		ToolResultDetectors: detect.Injection(),
		// Only runs on /pii, and keeps this mode there.
		DetectorModes: map[string]Mode{"email_address": ModeRedact},
		Routes: []Route{
			{Prefix: "/plain", Upstream: mustURL(t, up.URL)},
			{Prefix: "/pii", Upstream: mustURL(t, up.URL), Detectors: withPII},
			{Prefix: "/tools", Upstream: mustURL(t, up.URL), ToolResultDetectors: none},
		},
	})
	email := chatBody("write to dana@corp.test")
	secret := chatBody("key " + fakeGitHub)
	tool := `{"messages":[{"role":"tool","tool_call_id":"c1","content":"` + injected + `"}]}`
	for _, tc := range []struct {
		path, body, want string
	}{
		{"/v1/x", email, ""},
		{"/v1/x", tool, "blocked"},
		{"/plain/v1/x", email, ""},
		{"/plain/v1/x", tool, "blocked"},
		{"/pii/v1/x", email, "redacted"},
		{"/pii/v1/x", secret, "blocked"},
		{"/pii/v1/x", tool, "blocked"},
		{"/tools/v1/x", tool, ""},
		{"/tools/v1/x", secret, "blocked"},
	} {
		resp, _ := post(t, gw+tc.path, "application/json", tc.body)
		if got := resp.Header.Get(ActionHeader); got != tc.want {
			t.Errorf("%s with %s: action = %q, want %q", tc.path, tc.body, got, tc.want)
		}
	}
}

func TestUpstreamErrorNamesTheHost(t *testing.T) {
	down := httptest.NewServer(nil)
	host := mustURL(t, down.URL).Host
	down.Close()
	gw, logs := newGatewayWithCredentials(t, newUpstream(t), Config{Routes: []Route{
		{Prefix: "/down", Upstream: mustURL(t, "http://"+host)},
	}})
	if resp, _ := postWithHeaders(t, gw+"/down/v1/x", nil); resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if !strings.Contains(logs.String(), `"upstream":"`+host+`"`) {
		t.Errorf("log does not name %s: %s", host, logs.String())
	}
}

func TestNewRejectsRoutes(t *testing.T) {
	ok := mustURL(t, "https://api.example")
	cases := map[string][]Route{
		`invalid route ""`:             {{Upstream: ok}},
		`invalid route "/"`:            {{Prefix: "/", Upstream: ok}},
		`invalid route "a"`:            {{Prefix: "a", Upstream: ok}},
		`invalid route "/a/"`:          {{Prefix: "/a/", Upstream: ok}},
		`invalid route "/a/../b"`:      {{Prefix: "/a/../b", Upstream: ok}},
		`invalid route "/%61"`:         {{Prefix: "/%61", Upstream: ok}},
		"answers /healthz itself":      {{Prefix: "/healthz", Upstream: ok}},
		"route /a is given twice":      {{Prefix: "/a", Upstream: ok}, {Prefix: "/a", Upstream: ok}},
		"route /a: upstream URL":       {{Prefix: "/a"}},
		"route /a: upstream scheme":    {{Prefix: "/a", Upstream: mustURL(t, "ftp://api.example")}},
		"route /a: the upstream key":   {{Prefix: "/a", Upstream: ok, UpstreamKey: "two words"}},
		"route /a: unknown upstream k": {{Prefix: "/a", Upstream: ok, UpstreamKey: "k", UpstreamKeyHeader: "Cookie"}},

		`route /a: unknown mode "off"`:       {{Prefix: "/a", Upstream: ok, Mode: "off"}},
		`route /a: detector mode for "nope"`: {{Prefix: "/a", Upstream: ok, DetectorModes: map[string]Mode{"nope": ModeBlock}}},

		// Runs on another route, but not on this one.
		`route /a: detector mode for "email_address"`: {
			{Prefix: "/a", Upstream: ok, DetectorModes: map[string]Mode{"email_address": ModeBlock}},
			{Prefix: "/b", Upstream: ok, Detectors: detect.PII()},
		},
	}
	for want, routes := range cases {
		_, err := New(Config{Upstream: ok, Routes: routes})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want one containing %q", err, want)
		}
	}
}
