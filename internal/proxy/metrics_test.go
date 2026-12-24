package proxy

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/roei10101/promptgate/internal/metrics"
)

func newMeteredGateway(t *testing.T, upstreamURL string, modes map[string]Mode) (string, *metrics.Registry) {
	t.Helper()
	target, err := url.Parse(upstreamURL)
	if err != nil {
		t.Fatal(err)
	}
	reg := metrics.NewRegistry()
	h, err := New(Config{
		Upstream:      target,
		Mode:          ModeBlock,
		DetectorModes: modes,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics:       NewMetrics(reg),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL, reg
}

func scrape(t *testing.T, reg *metrics.Registry) string {
	t.Helper()
	srv := httptest.NewServer(Handler(reg))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != metrics.ContentType {
		t.Errorf("Content-Type = %q, want %q", ct, metrics.ContentType)
	}
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func TestMetricsCountRequestsAndFindings(t *testing.T) {
	up := newUpstream(t)
	gw, reg := newMeteredGateway(t, up.URL, map[string]Mode{"github_token": ModeRedact})

	post(t, gw+"/v1/chat/completions", "application/json", chatBody("hello"))
	post(t, gw+"/v1/chat/completions", "application/json", chatBody("key "+fakeAWS))
	post(t, gw+"/v1/chat/completions", "application/json", chatBody("token "+fakeGitHub))
	post(t, gw+"/v1/chat/completions", "application/json", `{"broken"`)
	if resp, err := http.Get(gw + HealthPath); err == nil {
		resp.Body.Close()
	}

	got := scrape(t, reg)
	for _, line := range []string{
		`promptgate_requests_total{code="200",action="none"} 1`,
		`promptgate_requests_total{code="403",action="blocked"} 1`,
		`promptgate_requests_total{code="200",action="redacted"} 1`,
		`promptgate_requests_total{code="400",action="rejected"} 1`,
		`promptgate_findings_total{detector="aws_access_key_id",mode="block"} 1`,
		`promptgate_findings_total{detector="github_token",mode="redact"} 1`,
		`promptgate_upstream_errors_total 0`,
		`promptgate_request_duration_seconds_count 4`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in:\n%s", line, got)
		}
	}
	if strings.Contains(got, HealthPath) || strings.Contains(got, `_count 5`) {
		t.Errorf("health check was counted:\n%s", got)
	}
}

func TestMetricsCountUpstreamErrors(t *testing.T) {
	// A server that is closed right away gives an address that refuses
	// connections.
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	gw, reg := newMeteredGateway(t, dead.URL, nil)

	resp, _ := post(t, gw+"/v1/models", "text/plain", "")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	got := scrape(t, reg)
	for _, line := range []string{
		`promptgate_upstream_errors_total 1`,
		`promptgate_requests_total{code="502",action="none"} 1`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in:\n%s", line, got)
		}
	}
}

// increase() and rate() miss the first event of a series that did not exist
// before it.
func TestRareEventsAreExportedBeforeTheFirstOne(t *testing.T) {
	reg := metrics.NewRegistry()
	NewMetrics(reg)
	out := scrape(t, reg)
	for _, want := range []string{
		"promptgate_upstream_errors_total 0\n",
		`promptgate_canary_leaks_total{mode="block",streamed="false"} 0` + "\n",
		`promptgate_canary_leaks_total{mode="monitor",streamed="true"} 0` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestMetricsHandlerMethods(t *testing.T) {
	srv := httptest.NewServer(Handler(metrics.NewRegistry()))
	defer srv.Close()

	resp, err := http.Post(srv.URL, "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, HEAD" {
		t.Errorf("POST: status %d, Allow %q", resp.StatusCode, resp.Header.Get("Allow"))
	}

	resp, err = http.Head(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("HEAD: status %d", resp.StatusCode)
	}
}

func TestNilMetricsRecordNothing(_ *testing.T) {
	var m *Metrics
	m.observeRequest(200, "", 0)
	m.observeFindings([]Violation{{Detector: "x"}}, func(string) Mode { return ModeBlock })
	m.observeUpstreamError()
}

func TestMetricsCountCanaryLeaks(t *testing.T) {
	reg := metrics.NewRegistry()
	gw, _ := canaryGateway(t, sse(chatDelta("pg-canary"), chatDelta("-7f3a9c2e")), Config{
		Canaries: []string{testCanary},
		Metrics:  NewMetrics(reg),
	})
	post(t, gw+"/v1/chat/completions", "application/json", `{"stream":true}`)

	want := `promptgate_canary_leaks_total{mode="block",streamed="true"} 1`
	if out := scrape(t, reg); !strings.Contains(out, want) {
		t.Fatalf("missing %q in:\n%s", want, out)
	}
}
