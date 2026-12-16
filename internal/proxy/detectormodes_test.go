package proxy

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/detect"
)

// newGatewayWithModes starts a gateway with a default mode and per-detector
// overrides, and returns its base URL and log buffer.
func newGatewayWithModes(t *testing.T, up *upstream, mode Mode, modes map[string]Mode) (string, *syncBuffer) {
	t.Helper()
	target, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	h, err := New(Config{
		Upstream:      target,
		Mode:          mode,
		DetectorModes: modes,
		Logger:        slog.New(slog.NewJSONHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL, logs
}

func TestDetectorModeBlockOverridesDefault(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithModes(t, up, ModeMonitor, map[string]Mode{"aws_access_key_id": ModeBlock})

	resp, body := post(t, gw+"/v1/chat/completions", "application/json",
		chatBody("key "+fakeAWS+" and token "+fakeGitHub))

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if len(up.seen()) != 0 {
		t.Fatal("a blocked request reached the upstream")
	}
	if !strings.Contains(body, "it contains aws_access_key_id\"") {
		t.Errorf("the message should name only the blocking detector: %s", body)
	}
}

func TestDetectorModeRedactsOneDetectorAndMonitorsTheRest(t *testing.T) {
	up := newUpstream(t)
	gw, logs := newGatewayWithModes(t, up, ModeMonitor, map[string]Mode{"aws_access_key_id": ModeRedact})

	resp, _ := post(t, gw+"/v1/chat/completions", "application/json",
		chatBody("key "+fakeAWS+" and token "+fakeGitHub))

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get(ActionHeader); got != "redacted" {
		t.Errorf("%s = %q, want redacted", ActionHeader, got)
	}
	seen := up.seen()
	if len(seen) != 1 {
		t.Fatalf("upstream saw %d requests, want 1", len(seen))
	}
	if sent := seen[0].Body; strings.Contains(sent, fakeAWS) || !strings.Contains(sent, fakeGitHub) {
		t.Errorf("want the AWS key redacted and the GitHub token kept: %s", sent)
	}
	if !strings.Contains(logs.String(), `"action":"redact"`) {
		t.Errorf("log should record the redact action: %s", logs.String())
	}
}

func TestDetectorModeMonitorLetsDefaultBlockedSecretThrough(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithModes(t, up, ModeBlock, map[string]Mode{"github_token": ModeMonitor})
	body := chatBody("token " + fakeGitHub)

	resp, _ := post(t, gw+"/v1/chat/completions", "application/json", body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get(ActionHeader); got != "monitored" {
		t.Errorf("%s = %q, want monitored", ActionHeader, got)
	}
	if seen := up.seen(); len(seen) != 1 || seen[0].Body != body {
		t.Fatalf("upstream did not receive the original body: %+v", seen)
	}
}

func TestNewRejectsBadDetectorModes(t *testing.T) {
	target, _ := url.Parse("https://api.example")
	bad := map[string]map[string]Mode{
		"unknown detector":      {"no_such_detector": ModeBlock},
		"pii detector disabled": {"email_address": ModeRedact},
		"invalid mode":          {"jwt": "shrug"},
	}
	for name, modes := range bad {
		if _, err := New(Config{Upstream: target, DetectorModes: modes}); err == nil {
			t.Errorf("%s: New succeeded, want an error", name)
		}
	}
	withPII := append(detect.Secrets(), detect.PII()...)
	if _, err := New(Config{Upstream: target, Detectors: withPII, DetectorModes: map[string]Mode{"email_address": ModeRedact}}); err != nil {
		t.Errorf("a mode for an enabled PII detector was rejected: %v", err)
	}
}

func TestParseDetectorModes(t *testing.T) {
	got, err := ParseDetectorModes(" private_key=block, email_address = Redact ")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["private_key"] != ModeBlock || got["email_address"] != ModeRedact {
		t.Errorf("got %v", got)
	}
	if got, err := ParseDetectorModes(""); err != nil || got != nil {
		t.Errorf(`ParseDetectorModes("") = %v, %v; want nil, nil`, got, err)
	}
	for _, in := range []string{"jwt", "=block", "jwt=off", "jwt=block,jwt=redact"} {
		if _, err := ParseDetectorModes(in); err == nil {
			t.Errorf("ParseDetectorModes(%q) succeeded, want an error", in)
		}
	}
}
