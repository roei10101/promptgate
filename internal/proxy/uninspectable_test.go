package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func newGatewayWithPolicy(t *testing.T, up *upstream, policy Uninspectable) (string, *syncBuffer) {
	t.Helper()
	target, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	h, err := New(Config{Upstream: target, Uninspectable: policy, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL, logs
}

func send(t *testing.T, url, encoding, body string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

var uninspectableCases = []struct {
	name, encoding, body string
	rejectStatus         int
}{
	{"malformed JSON", "", `{"content": "` + fakeAWS, http.StatusBadRequest},
	{"two JSON documents", "", `{"a":"` + fakeAWS + `"} {"b":1}`, http.StatusBadRequest},
	{"unsupported encoding", "br", "opaque compressed bytes", http.StatusUnsupportedMediaType},
	{"stacked encodings", "gzip, br", "opaque compressed bytes", http.StatusUnsupportedMediaType},
}

func TestUninspectableBodiesAreRejectedByDefault(t *testing.T) {
	for _, tc := range uninspectableCases {
		t.Run(tc.name, func(t *testing.T) {
			up := newUpstream(t)
			gw, logs := newGatewayWithPolicy(t, up, "")

			resp, body := send(t, gw+"/v1/chat", tc.encoding, tc.body)

			if resp.StatusCode != tc.rejectStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.rejectStatus)
			}
			if got := resp.Header.Get(ActionHeader); got != "rejected" {
				t.Errorf("%s = %q, want rejected", ActionHeader, got)
			}
			var e errorBody
			if err := json.Unmarshal([]byte(body), &e); err != nil || e.Error.Type != "promptgate_uninspectable" {
				t.Errorf("error body = %s, want type promptgate_uninspectable", body)
			}
			if n := len(up.seen()); n != 0 {
				t.Errorf("upstream saw %d requests, want 0", n)
			}
			if !strings.Contains(logs.String(), "request body could not be inspected") {
				t.Errorf("no warning logged:\n%s", logs.String())
			}
			if strings.Contains(logs.String()+body, fakeAWS) {
				t.Error("the body's content leaked into the log or the response")
			}
		})
	}
}

func TestUninspectableBodiesAreForwardedWhenConfigured(t *testing.T) {
	for _, tc := range uninspectableCases {
		t.Run(tc.name, func(t *testing.T) {
			up := newUpstream(t)
			gw, logs := newGatewayWithPolicy(t, up, UninspectableForward)

			resp, _ := send(t, gw+"/v1/chat", tc.encoding, tc.body)

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if got := resp.Header.Get(ActionHeader); got != "uninspected" {
				t.Errorf("%s = %q, want uninspected", ActionHeader, got)
			}
			seen := up.seen()
			if len(seen) != 1 || seen[0].Body != tc.body {
				t.Fatalf("upstream did not receive the original body: %+v", seen)
			}
			if seen[0].Header.Get("Content-Encoding") != tc.encoding {
				t.Errorf("upstream Content-Encoding = %q, want %q unchanged",
					seen[0].Header.Get("Content-Encoding"), tc.encoding)
			}
			if !strings.Contains(logs.String(), `"policy":"forward"`) {
				t.Errorf("forwarding an uninspected body was not logged:\n%s", logs.String())
			}
		})
	}
}

func TestEmptyJSONBodyIsNotUninspectable(t *testing.T) {
	up := newUpstream(t)
	gw, _ := newGatewayWithPolicy(t, up, "")

	req, _ := http.NewRequest(http.MethodPost, gw+"/v1/chat", bytes.NewReader(nil))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200 for a request without a body", resp.StatusCode)
	}
}

func TestParseUninspectable(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Uninspectable
	}{
		{"reject", UninspectableReject},
		{" FORWARD ", UninspectableForward},
	} {
		if got, err := ParseUninspectable(tc.in); err != nil || got != tc.want {
			t.Errorf("ParseUninspectable(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
	if _, err := ParseUninspectable("ignore"); err == nil {
		t.Error("ParseUninspectable accepted an unknown policy")
	}
}

func TestNewRejectsUnknownUninspectablePolicy(t *testing.T) {
	target, _ := url.Parse("http://localhost:1")
	if _, err := New(Config{Upstream: target, Uninspectable: "ignore"}); err == nil {
		t.Error("New accepted an unknown uninspectable policy")
	}
}
