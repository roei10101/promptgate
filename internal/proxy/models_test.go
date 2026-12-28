package proxy

import (
	"bytes"
	"compress/gzip"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func newGatewayWithModels(t *testing.T, up *upstream, models []string) (string, *syncBuffer) {
	t.Helper()
	target, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	h, err := New(Config{
		Upstream:      target,
		AllowedModels: models,
		Logger:        slog.New(slog.NewJSONHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL, logs
}

func TestAllowedModelIsForwarded(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithModels(t, up, []string{"other", "test-*"})

	resp, _ := post(t, gw+"/v1/chat/completions", "application/json", chatBody("hello"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if len(up.seen()) != 1 {
		t.Fatal("an allowed request did not reach the upstream")
	}
}

func TestDisallowedModelIsRejected(t *testing.T) {
	up := newUpstream(t)
	gw, logs := newGatewayWithModels(t, up, []string{"approved-model"})

	resp, body := post(t, gw+"/v1/chat/completions", "application/json", chatBody("hello"))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if len(up.seen()) != 0 {
		t.Fatal("a request for a disallowed model reached the upstream")
	}
	if got := resp.Header.Get(ActionHeader); got != "blocked" {
		t.Errorf("%s = %q, want blocked", ActionHeader, got)
	}
	if !strings.Contains(body, `"type":"promptgate_model_not_allowed"`) || !strings.Contains(body, `test-model`) {
		t.Errorf("error body: %s", body)
	}
	if !strings.Contains(logs.String(), `"model":"test-model"`) {
		t.Errorf("the log should name the rejected model: %s", logs)
	}
}

func TestModelAllowListAppliesToGzipBodies(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithModels(t, up, []string{"approved-model"})

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(chatBody("hello")))
	_ = zw.Close()
	resp := postEncoded(t, gw+"/v1/chat/completions", "gzip", buf.Bytes())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

func TestRequestsWithoutAModelAreNotAffected(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithModels(t, up, []string{"approved-model"})

	resp, _ := post(t, gw+"/v1/files", "application/json", `{"purpose":"batch"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestNonStringModelNeverMatches(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithModels(t, up, []string{"x*"})

	resp, _ := post(t, gw+"/v1/chat/completions", "application/json", `{"model":["x"],"messages":[]}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

// Parsers disagree about which of several "model" keys counts, so a request
// must not get a model past the list by naming an approved one as well.
func TestEveryModelInTheBodyIsChecked(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithModels(t, up, []string{"approved-*"})

	for body, want := range map[string]int{
		`{"model":"other","model":"approved-a"}`:                   http.StatusForbidden,
		`{"model":"approved-a","model":"other"}`:                   http.StatusForbidden,
		`{"model":"other","messages":[],"MODEL":"approved-a"}`:     http.StatusForbidden,
		`{"Model":"other"}`:                                        http.StatusForbidden,
		`{"mod\u0065l":"other","model":"approved-a"}`:              http.StatusForbidden,
		`{"model":null}`:                                           http.StatusForbidden,
		`{"model":"approved-a","Model":"approved-b"}`:              http.StatusOK,
		`{"model":"approved-a","metadata":{"model":"other"}}`:      http.StatusOK,
		`{"model":"approved-a","tools":[{"model":"other"}],"n":1}`: http.StatusOK,
	} {
		if resp, _ := post(t, gw+"/v1/chat/completions", "application/json", body); resp.StatusCode != want {
			t.Errorf("%s: status = %d, want %d", body, resp.StatusCode, want)
		}
	}
}

func TestModelAllowed(t *testing.T) {
	allowed := []string{"gpt-4o-mini", "mistral-large-*"}
	for model, want := range map[string]bool{
		"gpt-4o-mini":            true,
		"gpt-4o-mini-2024-07-18": false,
		"gpt-4o":                 false,
		"mistral-large-2411":     true,
		"mistral-large-":         true,
		"mistral-small":          false,
		"":                       false,
	} {
		if got := modelAllowed(allowed, model); got != want {
			t.Errorf("modelAllowed(%q) = %v, want %v", model, got, want)
		}
	}
}

func TestParseAllowedModels(t *testing.T) {
	got, err := ParseAllowedModels(" gpt-4o-mini , mistral-large-* ")
	if err != nil || strings.Join(got, "|") != "gpt-4o-mini|mistral-large-*" {
		t.Fatalf("got %q, %v", got, err)
	}
	if got, err := ParseAllowedModels(""); got != nil || err != nil {
		t.Errorf("empty: got %q, %v", got, err)
	}
	for _, bad := range []string{"a,,b", "*", "gpt-*-mini", "a,"} {
		if _, err := ParseAllowedModels(bad); err == nil {
			t.Errorf("ParseAllowedModels(%q) succeeded", bad)
		}
	}
}
